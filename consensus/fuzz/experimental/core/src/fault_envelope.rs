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
    clog::{self, ClogPlan, Clogged, ONSET_FALLBACK, PLAN_TAIL_BYTES},
    fault_budget::{self, Decision, Fault, FaultBudget, Lifetime},
    slow::{self, SlowPlan, Slowed},
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_utils::FuzzRng;
use rand::RngExt as _;
use std::{fmt, ops::Range, time::Duration};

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

/// Bytes of a plan slot, the fixed region of a framed input that
/// [`Plans::from_slot`] reads.
pub const PLAN_SLOT_BYTES: usize = 16;

/// The bytes of a plan slot the clog plan draws from.
pub const CLOG_SUBSLOT: Range<usize> = 1..6;

/// The bytes of a plan slot the slow plan draws from.
pub const SLOW_SUBSLOT: Range<usize> = 6..11;

/// The bytes of a plan slot the third axis draws from.
pub const THIRD_SUBSLOT: Range<usize> = 11..PLAN_SLOT_BYTES;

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

    /// The plans of a plan slot for a run of [`slow::NODES`] validators
    /// ([`Self::from_slot_for`]).
    pub fn from_slot(slot: [u8; PLAN_SLOT_BYTES]) -> Self {
        Self::from_slot_for(slow::NODES, slot)
    }

    /// The plans of a plan slot for a run of `n` validators. Pure: the same
    /// slot gives the same plans.
    ///
    /// Byte 0 gives the axes, `1 + slot[0] % 7`: one of the seven non-empty
    /// sets, so every slot, the all-zero one included, arms at least one axis.
    /// Each axis draws only from its own sub-slot: a set clog bit with
    /// [`ClogPlan::draw_some`] over [`CLOG_SUBSLOT`], a set slow bit with
    /// [`SlowPlan::draw_for`] of `n` nodes over [`SLOW_SUBSLOT`], and a set
    /// third bit keeps [`THIRD_SUBSLOT`] for [`FaultEnvelope::third`]. A
    /// change to the bytes of one sub-slot changes no other axis and not the
    /// mask.
    ///
    /// # Panics
    ///
    /// Panics if the slow bit is set and `n` is not a size
    /// [`SlowPlan::draw_for`] takes.
    pub fn from_slot_for(n: usize, slot: [u8; PLAN_SLOT_BYTES]) -> Self {
        let axes = Axes::new(1 + slot[0] % 7);
        Self {
            axes,
            clogs: if axes.clog() {
                ClogPlan::draw_some(&slot[CLOG_SUBSLOT])
            } else {
                ClogPlan::default()
            },
            slow: if axes.slow() {
                SlowPlan::draw_for(n, &slot[SLOW_SUBSLOT])
            } else {
                SlowPlan::default()
            },
            tail: if axes.third() {
                slot[THIRD_SUBSLOT].to_vec()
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

    /// Fits the clogs into `window`, a heal before [`clog::CLOG_WINDOW`]
    /// ([`ClogPlan::fit`]).
    pub fn fit_clogs(&mut self, window: Duration) {
        self.clogs.fit(window);
    }

    /// Asks `budget` for the clogs and slow links of the run, among `n`
    /// validators, and keeps only what it grants. A clog on node `c.node % n`
    /// is [`Fault::Clogged`] until its end, or until `heal.clogs_by` when that
    /// comes first. A node among the first `n` of the slow plan's participants
    /// that sends to one of them on a pair with a non-zero class or a spell is
    /// [`Fault::Slowed`] until `heal.slow_by`; when that is refused, its pairs
    /// keep their underlying links and lose their spells. The slow plan keeps
    /// its number of participants.
    pub fn admit(&mut self, budget: &mut FaultBudget, n: usize, heal: Heal) {
        self.clogs.retain(|clog| {
            let end = clog.start + clog.length;
            let heal_by = heal.clogs_by.map_or(end, |by| end.min(by));
            budget.request(
                usize::from(clog.node) % n,
                Fault::Clogged,
                Lifetime::Temporary { heal_by },
            ) == Decision::Granted
        });

        let size = self.slow.nodes();
        let nodes = n.min(size);
        let mut classes = vec![vec![0u8; size]; size];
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
        self.slow = SlowPlan::new_for(size, classes).with_spells(kept);
    }

    /// Runs `f` on the inner input with `budget` armed ([`fault_budget::arm`])
    /// and, inside it, the clogs and the slow links armed as
    /// [`Clogged::run`] and [`Slowed::run`] arm them. Everything is disarmed
    /// when `f` returns or unwinds.
    pub fn run<R>(self, budget: FaultBudget, f: impl FnOnce(I) -> R) -> R {
        let _armed = fault_budget::arm(budget);
        Clogged {
            inner: self.inner,
            plan: self.clogs,
        }
        .run(|inner| {
            Slowed {
                inner,
                plan: self.slow,
            }
            .run(f)
        })
    }

    /// [`Self::run`] with the clogs' onset gated on the run's first progress
    /// ([`clog::gated`], at most [`ONSET_FALLBACK`] after the clogs attach), for
    /// a runner that attaches its clogs at network setup: a clog keeps its
    /// drawn end and so stays inside what `budget` recorded.
    pub fn run_gated<R>(self, budget: FaultBudget, f: impl FnOnce(I) -> R) -> R {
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
        clog::{self, CLOG_WINDOW, Clog, Dir},
        fault_budget::Phase,
    };
    use rand::Rng as _;
    use std::collections::BTreeSet;

    const ALL: u8 = Axes::CLOG | Axes::SLOW | Axes::THIRD;

    fn secs(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    /// The mask of a plan slot comes from byte 0 alone and is never empty, and
    /// a set axis keeps its plan whichever other axes are set. The all-zero
    /// slot arms the clog axis.
    #[test]
    fn a_plan_slot_arms_the_axes_of_its_first_byte() {
        let mut rng = commonware_utils::test_rng();
        let mut slot = [0u8; PLAN_SLOT_BYTES];
        rng.fill_bytes(&mut slot);
        slot[0] = 6;
        let all = Plans::from_slot(slot);
        assert_eq!(all.axes.bits(), ALL);
        for byte in 0..=u8::MAX {
            slot[0] = byte;
            let plans = Plans::from_slot(slot);
            assert_eq!(plans.axes.bits(), 1 + byte % 7, "byte {byte}");
            let expect = |set: bool, plan: &ClogPlan| {
                if set {
                    plan.clone()
                } else {
                    ClogPlan::default()
                }
            };
            assert_eq!(plans.clogs, expect(plans.axes.clog(), &all.clogs));
            assert!(!plans.axes.clog() || !plans.clogs.is_empty());
            if plans.axes.slow() {
                assert_eq!(plans.slow, all.slow);
            } else {
                assert_eq!(plans.slow, SlowPlan::default());
            }
            if plans.axes.third() {
                assert_eq!(plans.tail, all.tail);
            } else {
                assert!(plans.tail.is_empty());
            }
        }

        let zero = Plans::from_slot([0; PLAN_SLOT_BYTES]);
        assert_eq!(zero.axes, Axes::new(Axes::CLOG));
        assert!(!zero.clogs.is_empty());
    }

    /// A byte of one sub-slot changes only the plan of its own axis.
    #[test]
    fn each_axis_of_a_plan_slot_reads_only_its_own_sub_slot() {
        let mut rng = commonware_utils::test_rng();
        for _ in 0..256 {
            let mut slot = [0u8; PLAN_SLOT_BYTES];
            rng.fill_bytes(&mut slot);
            slot[0] = 6;
            let base = Plans::from_slot(slot);
            assert_eq!(base.tail, slot[THIRD_SUBSLOT]);
            for index in 1..PLAN_SLOT_BYTES {
                let mut mutated = slot;
                mutated[index] ^= rng.random_range(1..=u8::MAX);
                let plans = Plans::from_slot(mutated);
                assert_eq!(plans.axes, base.axes);
                if !CLOG_SUBSLOT.contains(&index) {
                    assert_eq!(plans.clogs, base.clogs, "byte {index}");
                }
                if !SLOW_SUBSLOT.contains(&index) {
                    assert_eq!(plans.slow, base.slow, "byte {index}");
                }
                if !THIRD_SUBSLOT.contains(&index) {
                    assert_eq!(plans.tail, base.tail, "byte {index}");
                }
            }
        }
    }

    /// The 5-byte sub-slots reach every family of their plans: plain and
    /// swizzle clog plans of every size and direction, every slow class, and
    /// pairs with each spell count. (The cuts a third sub-slot reaches are
    /// checked by the Simplex compound runner that draws them.)
    #[test]
    fn the_sub_slots_of_a_plan_slot_reach_every_fault_plan_family() {
        let mut rng = commonware_utils::test_rng();
        let (mut swizzles, mut plain) = (0, 0);
        let mut sizes = BTreeSet::new();
        let mut dirs = BTreeSet::new();
        let mut classes = BTreeSet::new();
        let mut spell_counts = BTreeSet::new();
        for _ in 0..2_000 {
            let mut slot = [0u8; PLAN_SLOT_BYTES];
            rng.fill_bytes(&mut slot);
            slot[0] = 6;
            let plans = Plans::from_slot(slot);
            let clogs = plans.clogs.clogs();
            if clog::tests::is_swizzle(clogs) {
                swizzles += 1;
            } else {
                plain += 1;
            }
            sizes.insert(clogs.len());
            dirs.extend(clogs.iter().map(|clog| format!("{:?}", clog.dir)));
            for sender in 0..slow::NODES {
                for receiver in (0..slow::NODES).filter(|receiver| *receiver != sender) {
                    classes.insert(plans.slow.class(sender, receiver));
                    let spells = plans
                        .slow
                        .spells()
                        .iter()
                        .filter(|spell| spell.sender == sender && spell.receiver == receiver);
                    spell_counts.insert(spells.count());
                }
            }
        }
        assert!(
            swizzles > 0 && plain > 0,
            "{swizzles} swizzles, {plain} plain"
        );
        assert_eq!(sizes, (1..=clog::MAX_CLOGS).collect());
        assert_eq!(dirs.len(), 3, "{dirs:?}");
        assert_eq!(classes, (0..slow::CLASSES as u8).collect());
        for count in [0, 1, 3, 10] {
            assert!(spell_counts.contains(&count), "{spell_counts:?}");
        }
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
        // GST and lead-in, and no tag (the inner decoder).
        let others = [0x9e, 0x3c, 0xc5, 0x9d, 0xa4, 0x5a, 0x4b, 0x00];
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

    /// A plan slot for four nodes gives the plans of [`Plans::from_slot`], and
    /// for seven a slow plan of seven drawn from the same slow sub-slot; the
    /// other axes do not depend on the size.
    #[test]
    fn a_plan_slot_sizes_its_slow_plan_to_the_committee() {
        let mut rng = commonware_utils::test_rng();
        let mut slowed = 0;
        for _ in 0..256 {
            let mut slot = [0u8; PLAN_SLOT_BYTES];
            rng.fill_bytes(&mut slot);
            assert_eq!(
                Plans::from_slot_for(slow::NODES, slot),
                Plans::from_slot(slot)
            );
            let four = Plans::from_slot(slot);
            let seven = Plans::from_slot_for(7, slot);
            assert_eq!((seven.axes, &seven.clogs), (four.axes, &four.clogs));
            if seven.axes.slow() {
                slowed += 1;
                assert_eq!(seven.slow, SlowPlan::draw_for(7, &slot[SLOW_SUBSLOT]));
                assert_eq!(seven.slow.nodes(), 7);
            } else {
                assert_eq!(seven.slow, SlowPlan::default());
            }
        }
        assert!(slowed > 0);
    }

    /// A slow plan of seven participants keeps every slowed sender the budget
    /// grants, and the spells of those senders, past the first four included.
    #[test]
    fn admit_takes_every_participant_of_a_larger_plan() {
        let mut classes = vec![vec![0u8; 7]; 7];
        for (sender, row) in classes.iter_mut().enumerate() {
            row[(sender + 1) % 7] = 2;
        }
        let spell = slow::Spell {
            sender: 5,
            receiver: 6,
            start: Duration::ZERO,
            length: Duration::from_millis(5),
            extra: Duration::from_millis(1),
        };
        let slow = SlowPlan::new_for(7, classes).with_spells(vec![spell]);
        let mut budget = FaultBudget::new(7, 2).with_barrier(secs(20));
        let mut run = envelope(Vec::new(), slow.clone());
        run.admit(
            &mut budget,
            7,
            Heal {
                clogs_by: None,
                slow_by: secs(5),
            },
        );
        assert_eq!(run.slow, slow);
        assert_eq!(run.slow.spells(), &[spell]);
        assert_eq!(budget.faulty(), 7);
        assert_eq!(budget.faults(6), vec![Fault::Slowed]);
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
