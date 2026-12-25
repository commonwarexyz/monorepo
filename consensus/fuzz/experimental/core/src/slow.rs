//! Slow links: every directed pair of the simulated network gets a speed class
//! until GST, drawn from the input's tail bytes.
//!
//! A class adds a latency and a jitter to the link the harness gives the pair
//! (its underlying link) and keeps that link's success rate. The simulated
//! network itself is never changed: the harness installs the class link in
//! place of the underlying one, so delivery on the pair keeps the simulator's
//! order across channels. Class 0 adds nothing.
//!
//! A fuzz target opts in by wrapping its input in [`Slowed`] and calling
//! [`Slowed::run`]. The plan reaches the network builders through a
//! thread-local, as a clog plan does (see [`crate::clog`]). Each builder calls
//! [`attach`] once with its family's class table, and the harness passes every
//! link it installs through [`link`]. At GST the harness calls [`gst`] before it
//! heals: from then on [`link`] gives each pair its underlying link back, so the
//! heal restores the links the run had before the classes, per pair. A harness
//! that calls [`gst_to_heal`] instead gets the heal's own link on every pair, so
//! its heal also ends a lossy underlying link. Without an
//! attached plan [`link`] returns the link it is given, so a target that does
//! not use [`Slowed`] runs as before.
//!
//! The plan also holds slow spells: for a few milliseconds a pair's class link
//! gets an extra latency of up to 5 s. [`spells`] starts a task that updates
//! the pair's link to the slower one and back in place with the simulator's
//! `update_link`. While the spells run, a pair's link is its class link plus
//! the extra latency of its active spell, with a gray failure's degradation on
//! top while it degrades the pair ([`crate::gray_failure::over`]), whoever
//! installs it: a spell only
//! updates a link that exists, and a cut or crash that removes and re-adds the
//! link keeps the spell's state, so spells, cuts and crashes commute.
//! Messages already sent keep their arrival times, no in-flight
//! message is dropped, and the pair keeps its order on every channel.
//! Because of that order, every message the sender sends while the delayed
//! one is in flight becomes ready with it: many quota bursts of one sender at
//! once. The receivers of [`crate::clog::wrap`] and
//! [`crate::clog::Receiver::plain`] pace that backlog as one quota-bound
//! connection would, a burst and then the quota's rate by the runtime's
//! clock, so it reaches the consumer later than without the spell and never
//! more than a burst per origin at once.
//! [`SlowPlan::loss_only`] makes the same updates with the class link (without
//! the extra latency) as a control. [`gst`] stops the task before the heal: no
//! spell starts after GST.
//!
//! A runner whose network faults start after a lead-in splits [`attach`] in
//! two. [`prepare`] attaches the plan with every link healthy: [`link`] returns
//! the link it is given. [`start`], at the fault onset, fits the spells into the
//! fault phase ([`SlowPlan::fit_spells`]), slows the installed links and starts
//! the spells. After [`gst`] such a run's [`link`] returns the link it is
//! given, so the heal installs its own healthy link on every pair.

use crate::{
    FAULT_PHASE,
    clog::PLAN_TAIL_BYTES,
    utils::{BaselineTopology, MAX_PARTITION_NODES, SetPartition},
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_macros::select;
use commonware_p2p::simulated::{Error, Link, Oracle};
use commonware_runtime::{Clock, Handle, Spawner, Supervisor, deterministic};
use commonware_utils::{
    Array, FuzzRng, Probability,
    channel::{fallible::OneshotExt as _, oneshot},
};
use rand::RngExt as _;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

/// The committee size of a plan from [`SlowPlan::new`], [`SlowPlan::draw`] and
/// [`SlowPlan::default`]. [`SlowPlan::new_for`] and [`SlowPlan::draw_for`] take
/// any size from 2 to [`MAX_PARTITION_NODES`]. A plan has a class for each
/// directed pair among its participants; a pair with a participant past them
/// keeps its underlying link.
pub const NODES: usize = 4;

/// The number of speed classes.
pub const CLASSES: usize = 4;

/// Mixed into every byte of the plan stream, so that the stream differs from
/// the clog plan's, the crash plan's, the GST's and the runtime's streams over
/// the same bytes.
pub const PLAN_TAG: u8 = 0x3c;

/// What a class adds to a link: a latency and a jitter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delta {
    /// Added to the link's mean latency.
    pub latency: Duration,
    /// Added to the link's latency deviation.
    pub jitter: Duration,
}

impl Delta {
    const fn millis(latency: u64, jitter: u64) -> Self {
        Self {
            latency: Duration::from_millis(latency),
            jitter: Duration::from_millis(jitter),
        }
    }

    /// `link` slowed by this delta: its success rate is kept.
    pub fn apply(&self, link: &Link) -> Link {
        Link {
            latency: link.latency + self.latency,
            jitter: link.jitter + self.jitter,
            success_rate: link.success_rate,
        }
    }
}

/// What each class adds, by class. Class 0 adds nothing.
pub type ClassTable = [Delta; CLASSES];

/// The classes of the Simplex targets. On their 10 ms / 1 ms link they give
/// 10 / 1, 50 / 10, 150 / 30 and 400 / 80 ms latency / jitter.
pub const SIMPLEX_CLASSES: ClassTable = [
    Delta::millis(0, 0),
    Delta::millis(40, 9),
    Delta::millis(140, 29),
    Delta::millis(390, 79),
];

/// The classes of the marshal targets. On their 100 ms / 1 ms link they give
/// 100 / 1, 150 / 10, 250 / 30 and 400 / 60 ms latency / jitter.
pub const MARSHAL_CLASSES: ClassTable = [
    Delta::millis(0, 0),
    Delta::millis(50, 9),
    Delta::millis(150, 29),
    Delta::millis(300, 59),
];

/// The number of spells a pair can get, by draw.
const SPELL_COUNTS: [usize; 4] = [0, 1, 3, 10];

/// The length of a spell, in milliseconds, by draw.
const SPELL_LENGTHS: [u64; 4] = [5, 20, 50, 100];

/// The largest extra latency of a spell, in milliseconds, by draw.
const SPELL_MAX_EXTRA: [u64; 4] = [250, 1_000, 2_500, 5_000];

/// One slow spell: from `start` for `length`, the link from `sender` to
/// `receiver` is its class link with `extra` more latency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spell {
    /// The sending participant's index.
    pub sender: usize,
    /// The receiving participant's index.
    pub receiver: usize,
    /// When the spell starts, from the spells' origin ([`spells_origin`]).
    pub start: Duration,
    /// How long the spell lasts.
    pub length: Duration,
    /// The latency the spell adds to the class link.
    pub extra: Duration,
}

impl Spell {
    /// When the spell ends, from the spells' origin ([`spells_origin`]).
    pub fn end(&self) -> Duration {
        self.start + self.length
    }
}

/// The link a spell installs at its start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Churn {
    /// The class link with the spell's extra latency.
    #[default]
    Slow,
    /// The class link itself: a no-delay control that runs the same link updates
    /// at the same times.
    LossOnly,
}

/// The slow links of one run: a class for each directed pair among its first
/// [`SlowPlan::nodes`] participants, and the pairs' slow spells. The default
/// plan has [`NODES`] participants and slows nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlowPlan {
    /// The number of participants, 2 to [`MAX_PARTITION_NODES`].
    nodes: usize,
    /// The class of each directed pair, at `sender * nodes + receiver`.
    classes: Vec<u8>,
    /// Ordered by start.
    spells: Vec<Spell>,
    churn: Churn,
    /// The window the spells end by: [`FAULT_PHASE`] (`None`) until
    /// [`Self::fit_spells`] fits them into a shorter one.
    spell_window: Option<Duration>,
}

impl Default for SlowPlan {
    fn default() -> Self {
        Self::new([[0; NODES]; NODES])
    }
}

impl SlowPlan {
    /// The plan of [`NODES`] participants with class `classes[sender][receiver]`
    /// on each directed pair ([`Self::new_for`]).
    ///
    /// # Panics
    ///
    /// Panics as [`Self::new_for`] does.
    pub fn new(classes: [[u8; NODES]; NODES]) -> Self {
        Self::new_for(NODES, classes.iter().map(|row| row.to_vec()).collect())
    }

    /// The plan of `nodes` participants with class `classes[sender][receiver]`
    /// on each directed pair.
    ///
    /// # Panics
    ///
    /// Panics if `nodes` is not from 2 to [`MAX_PARTITION_NODES`], if
    /// `classes` is not `nodes` rows of `nodes` classes, if a class is not
    /// below [`CLASSES`], or if a pair of a node with itself has a class other
    /// than 0.
    pub fn new_for(nodes: usize, classes: Vec<Vec<u8>>) -> Self {
        assert!(
            (2..=MAX_PARTITION_NODES).contains(&nodes),
            "a slow plan has 2 to {MAX_PARTITION_NODES} nodes, not {nodes}"
        );
        assert!(
            classes.len() == nodes && classes.iter().all(|row| row.len() == nodes),
            "a slow plan of {nodes} nodes has {nodes} rows of {nodes} classes"
        );
        for (sender, row) in classes.iter().enumerate() {
            for (receiver, class) in row.iter().enumerate() {
                assert!(
                    usize::from(*class) < CLASSES,
                    "class {class} of {sender}->{receiver}"
                );
                assert!(
                    sender != receiver || *class == 0,
                    "a node has no link to itself: {sender}"
                );
            }
        }
        Self {
            nodes,
            classes: classes.into_iter().flatten().collect(),
            spells: Vec::new(),
            churn: Churn::Slow,
            spell_window: None,
        }
    }

    /// The number of participants whose pairs the plan classes.
    pub const fn nodes(&self) -> usize {
        self.nodes
    }

    /// The plan with the spells `spells` added.
    ///
    /// # Panics
    ///
    /// Panics if a spell is on a pair of a node with itself or past the first
    /// [`Self::nodes`] participants, has no length, or starts before the end
    /// of an earlier spell on its pair.
    pub fn with_spells(mut self, mut spells: Vec<Spell>) -> Self {
        spells.sort_by_key(|spell| (spell.start, spell.sender, spell.receiver));
        for (index, spell) in spells.iter().enumerate() {
            assert!(
                spell.sender < self.nodes
                    && spell.receiver < self.nodes
                    && spell.sender != spell.receiver,
                "spell on {}->{}",
                spell.sender,
                spell.receiver
            );
            assert!(!spell.length.is_zero(), "spell without length: {spell:?}");
            assert!(
                spells[..index]
                    .iter()
                    .all(|earlier| earlier.sender != spell.sender
                        || earlier.receiver != spell.receiver
                        || earlier.end() <= spell.start),
                "overlapping spell: {spell:?}"
            );
        }
        self.spells = spells;
        self
    }

    /// The plan with the same classes and spells, used as a no-delay control:
    /// each spell runs the same `update_link` calls at the same times with the
    /// class link itself ([`Churn::LossOnly`]).
    pub fn loss_only(mut self) -> Self {
        self.churn = Churn::LossOnly;
        self
    }

    /// The plan of [`NODES`] participants for the fuzzer's input `data`
    /// ([`Self::draw_for`]).
    pub fn draw(data: &[u8]) -> Self {
        Self::draw_for(NODES, data)
    }

    /// The plan of `nodes` participants for the fuzzer's input `data`. Pure:
    /// the same bytes give the same plan.
    ///
    /// The plan is a [`FuzzRng`] stream over the last [`PLAN_TAIL_BYTES`] bytes
    /// of `data`, each XOR a tag; it takes no byte from any decoder. The empty
    /// input has the empty plan ([`Self::default`]). Otherwise each directed
    /// pair, sender by sender and then receiver by receiver, gets a class drawn
    /// uniformly from the [`CLASSES`] classes. Then, in the same pair order,
    /// each pair gets 0, 1, 3 or 10 spells. Each spell starts at a millisecond
    /// drawn uniformly in [`FAULT_PHASE`], lasts 5, 20, 50 or 100 ms, and adds
    /// a latency drawn uniformly in 1 ms steps up to 250 ms, 1 s, 2.5 s or
    /// 5 s. A spell that starts before an earlier one on its pair ends is left
    /// out.
    ///
    /// # Panics
    ///
    /// Panics if `nodes` is not from 2 to [`MAX_PARTITION_NODES`].
    pub fn draw_for(nodes: usize, data: &[u8]) -> Self {
        assert!(
            (2..=MAX_PARTITION_NODES).contains(&nodes),
            "a slow plan has 2 to {MAX_PARTITION_NODES} nodes, not {nodes}"
        );
        if data.is_empty() {
            return Self::default();
        }
        let tail = &data[data.len().saturating_sub(PLAN_TAIL_BYTES)..];
        let mut stream = FuzzRng::new(tail.iter().map(|byte| byte ^ PLAN_TAG).collect());
        let mut classes = vec![vec![0u8; nodes]; nodes];
        for (sender, row) in classes.iter_mut().enumerate() {
            for (receiver, class) in row.iter_mut().enumerate() {
                if sender != receiver {
                    *class = stream.random_range(0..CLASSES as u8);
                }
            }
        }
        let mut spells = Vec::new();
        for sender in 0..nodes {
            for receiver in (0..nodes).filter(|receiver| *receiver != sender) {
                let count = SPELL_COUNTS[stream.random_range(0..SPELL_COUNTS.len())];
                let mut pair: Vec<Spell> = (0..count)
                    .map(|_| {
                        let start = stream.random_range(0..FAULT_PHASE.as_millis() as u64);
                        let length = SPELL_LENGTHS[stream.random_range(0..SPELL_LENGTHS.len())];
                        let max = SPELL_MAX_EXTRA[stream.random_range(0..SPELL_MAX_EXTRA.len())];
                        Spell {
                            sender,
                            receiver,
                            start: Duration::from_millis(start),
                            length: Duration::from_millis(length),
                            extra: Duration::from_millis(stream.random_range(1..=max)),
                        }
                    })
                    .collect();
                pair.sort_by_key(|spell| spell.start);
                let mut free = Duration::ZERO;
                pair.retain(|spell| {
                    let keep = spell.start >= free;
                    if keep {
                        free = spell.end();
                    }
                    keep
                });
                spells.extend(pair);
            }
        }
        Self::new_for(nodes, classes).with_spells(spells)
    }

    /// The class of the link from `sender` to `receiver`: 0 for a pair with a
    /// participant past the first [`Self::nodes`].
    pub fn class(&self, sender: usize, receiver: usize) -> u8 {
        if sender < self.nodes && receiver < self.nodes {
            self.classes[sender * self.nodes + receiver]
        } else {
            0
        }
    }

    /// The spells, ordered by start.
    pub fn spells(&self) -> &[Spell] {
        &self.spells
    }

    /// Whether the plan slows nothing: every class is 0 and there is no spell.
    pub fn is_empty(&self) -> bool {
        self.classes.iter().all(|class| *class == 0) && self.spells.is_empty()
    }

    /// Fits the spells, drawn over [`FAULT_PHASE`], into `window`, a fault phase
    /// that ends earlier: each spell's start and length are scaled by `window`
    /// over the plan's spell window ([`FAULT_PHASE`] until a fit), a length to
    /// at least 1 ms (at most `window`) and a start to end by `window`. Each
    /// spell keeps its pair and its extra latency, and the classes and the
    /// churn are kept. A spell that the 1 ms floor makes overlap the previous
    /// spell on its pair is left out. The plan's spell window becomes
    /// `window`. A `window` no shorter than the plan's spell window leaves the
    /// spells as they are, so fitting twice into one window scales once; an
    /// empty `window` removes them.
    pub fn fit_spells(&mut self, window: Duration) {
        let from = self.spell_window.unwrap_or(FAULT_PHASE);
        if window >= from {
            return;
        }
        self.spell_window = Some(window);
        if window.is_zero() {
            self.spells.clear();
            return;
        }
        let scale = |span: Duration| {
            let nanos = span.as_nanos() * window.as_nanos() / from.as_nanos();
            Duration::from_nanos(u64::try_from(nanos).expect("below the spell window"))
        };
        for spell in &mut self.spells {
            let length = scale(spell.length)
                .max(Duration::from_millis(1))
                .min(window);
            spell.start = scale(spell.start).min(window - length);
            spell.length = length;
        }
        self.spells
            .sort_by_key(|spell| (spell.start, spell.sender, spell.receiver));
        let mut free = BTreeMap::new();
        self.spells.retain(|spell| {
            let pair = (spell.sender, spell.receiver);
            if free.get(&pair).is_some_and(|end| spell.start < *end) {
                return false;
            }
            free.insert(pair, spell.end());
            true
        });
    }
}

/// A fuzz target's input `inner` with the slow links of its run.
///
/// It decodes `inner` from all the bytes, as the typed entry of a target with
/// input `I` does, and draws `plan` with [`SlowPlan::draw`] over the same
/// bytes. So every input of `I` decodes to the same `inner` here. Never wrap an
/// input in both [`Slowed`] and [`crate::clog::Clogged`]: both read the tail.
#[derive(Clone, Debug)]
pub struct Slowed<I> {
    /// The target's own input.
    pub inner: I,
    /// The slow links of the run.
    pub plan: SlowPlan,
}

impl<'a, I: Arbitrary<'a>> Slowed<I> {
    /// The plan of the fuzzer's input `data`: [`SlowPlan::draw`], except that an
    /// input no longer than the minimum size of `I` (the shortest input the
    /// typed entry accepts) has the empty plan. So the empty and the minimal
    /// inputs keep their baseline scenario without slow links.
    pub fn plan_of(data: &[u8]) -> SlowPlan {
        if data.len() <= I::size_hint(0).0 {
            return SlowPlan::default();
        }
        SlowPlan::draw(data)
    }
}

impl<'a, I: Arbitrary<'a>> Arbitrary<'a> for Slowed<I> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let plan = Self::plan_of(u.peek_bytes(u.len()).unwrap_or_default());
        Ok(Self {
            inner: I::arbitrary(u)?,
            plan,
        })
    }

    fn arbitrary_take_rest(u: Unstructured<'a>) -> arbitrary::Result<Self> {
        let plan = Self::plan_of(u.peek_bytes(u.len()).unwrap_or_default());
        Ok(Self {
            inner: I::arbitrary_take_rest(u)?,
            plan,
        })
    }

    /// The lower bound of `I`; the plan reads bytes beyond those `I` needs.
    fn size_hint(depth: usize) -> (usize, Option<usize>) {
        (I::size_hint(depth).0, None)
    }

    fn try_size_hint(
        depth: usize,
    ) -> Result<(usize, Option<usize>), arbitrary::MaxRecursionReached> {
        Ok((I::try_size_hint(depth)?.0, None))
    }
}

impl<I> Slowed<I> {
    /// The input `inner` with the slow links `plan`.
    pub fn new(inner: I, plan: SlowPlan) -> Self {
        Self { inner, plan }
    }

    /// Runs `f` on the inner input with the plan armed on this thread: the first
    /// [`attach`] that `f` reaches starts it. The plan is disarmed and detached
    /// when `f` returns or unwinds. [`log`] and [`spells_origin`] are cleared
    /// at the start.
    pub fn run<R>(self, f: impl FnOnce(I) -> R) -> R {
        LOG.with_borrow_mut(Vec::clear);
        SPELLS_ORIGIN.set(None);
        let _armed = Armed::new(self.plan);
        f(self.inner)
    }
}

/// One link that [`link`] gave or that a spell installed while a plan was
/// attached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkCall {
    /// The sending participant's index.
    pub sender: usize,
    /// The receiving participant's index.
    pub receiver: usize,
    /// The link's mean latency.
    pub latency: Duration,
    /// The link's latency deviation.
    pub jitter: Duration,
    /// The link's success rate.
    pub success_rate: Probability,
    /// Whether [`gst`] had been called.
    pub after_gst: bool,
    /// For a link a spell installed, when it was in place, from the spells'
    /// origin ([`spells_origin`]);
    /// `None` for a link that [`link`] gave.
    pub spell: Option<Duration>,
}

/// Where a run that attached its plan with [`prepare`] stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlowPhase {
    /// Before [`start`]: every link is healthy.
    LeadIn,
    /// From [`start`] to [`gst`]: the classes and the spells apply.
    FaultPhase,
    /// After [`gst`]: every link is the heal's own.
    PostGst,
}

/// The attached plan of the current run.
struct Active {
    plan: SlowPlan,
    table: &'static ClassTable,
    /// The underlying link of each pair among the plan's participants, at
    /// `sender * nodes + receiver`: the last one the harness asked for before
    /// GST.
    underlying: Vec<Option<Link>>,
    after_gst: bool,
    /// Whether [`link`] gives the heal's own link after GST ([`gst_to_heal`]).
    heal_own: bool,
    /// The phase of a plan attached with [`prepare`]; `None` for one attached
    /// with [`attach`], whose classes apply from the network setup.
    phase: Option<SlowPhase>,
    /// The extra latency of the spell active on each pair, until [`gst`].
    active_extra: BTreeMap<(usize, usize), Duration>,
}

/// The spell task of the current run.
struct Spells {
    stop: oneshot::Sender<()>,
    handle: Handle<()>,
}

thread_local! {
    static ARMED: RefCell<Option<SlowPlan>> = const { RefCell::new(None) };
    static ACTIVE: RefCell<Option<Active>> = const { RefCell::new(None) };
    static SPELLS: RefCell<Option<Spells>> = const { RefCell::new(None) };
    static LOG: RefCell<Vec<LinkCall>> = const { RefCell::new(Vec::new()) };
    /// The origin of the last spell task on this thread, for [`spells_origin`].
    static SPELLS_ORIGIN: Cell<Option<SystemTime>> = const { Cell::new(None) };
}

/// Arms a plan for the life of the guard. A guard made inside another run on
/// the thread saves that run's plan, attached plan and spell task and puts
/// them back when it drops, so a nested run leaves the enclosing one as it
/// found it.
struct Armed {
    armed: Option<SlowPlan>,
    active: Option<Active>,
    spells: Option<Spells>,
}

impl Armed {
    fn new(plan: SlowPlan) -> Self {
        Self {
            armed: ARMED.replace(Some(plan)),
            active: ACTIVE.take(),
            spells: SPELLS.take(),
        }
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        ARMED.set(self.armed.take());
        ACTIVE.set(self.active.take());
        SPELLS.set(self.spells.take());
    }
}

impl Active {
    /// The slot of the pair from `sender` to `receiver` in `underlying`;
    /// `None` for a pair with a participant past the plan's.
    fn slot(&self, sender: usize, receiver: usize) -> Option<usize> {
        let nodes = self.plan.nodes();
        (sender < nodes && receiver < nodes).then(|| sender * nodes + receiver)
    }

    /// The underlying link of the pair from `sender` to `receiver`, if any.
    fn underlying(&self, sender: usize, receiver: usize) -> Option<&Link> {
        self.slot(sender, receiver)
            .and_then(|slot| self.underlying[slot].as_ref())
    }

    /// The link [`link`] returns for the pair from `sender` to `receiver` in
    /// place of `base`, and whether `base` becomes the pair's underlying link.
    fn resolve(&self, sender: usize, receiver: usize, base: &Link) -> (Link, bool) {
        let Some(slot) = self.slot(sender, receiver) else {
            return (base.clone(), false);
        };
        match self.phase {
            Some(SlowPhase::PostGst) => (base.clone(), false),
            Some(SlowPhase::LeadIn) => (base.clone(), true),
            None if self.after_gst && self.heal_own => (base.clone(), false),
            None if self.after_gst => (
                self.underlying[slot]
                    .clone()
                    .unwrap_or_else(|| base.clone()),
                false,
            ),
            Some(SlowPhase::FaultPhase) | None => {
                let class = self.table[usize::from(self.plan.class(sender, receiver))].apply(base);
                let extra = self
                    .active_extra
                    .get(&(sender, receiver))
                    .copied()
                    .unwrap_or_default();
                (
                    Link {
                        latency: class.latency + extra,
                        ..class
                    },
                    true,
                )
            }
        }
    }
}

/// Starts the armed plan with the classes of `table`, on a network whose links
/// the harness has not installed yet.
///
/// With no armed plan, or an empty one, it does nothing, so [`link`] keeps
/// returning the link it is given. A later [`attach`] in the same run starts
/// the plan again.
pub fn attach(table: &'static ClassTable) {
    let Some(plan) = ARMED.with_borrow(Clone::clone) else {
        return;
    };
    if plan.is_empty() {
        return;
    }
    let pairs = plan.nodes() * plan.nodes();
    ACTIVE.set(Some(Active {
        plan,
        table,
        underlying: vec![None; pairs],
        after_gst: false,
        heal_own: false,
        phase: None,
        active_extra: BTreeMap::new(),
    }));
    SPELLS.set(None);
}

/// Whether a plan that slows a link is armed on this thread, so that
/// [`attach`] or [`prepare`] would attach it.
pub fn armed() -> bool {
    ARMED.with_borrow(|armed| armed.as_ref().is_some_and(|plan| !plan.is_empty()))
}

/// The first step of a run whose slow links start after a lead-in: attaches the
/// armed plan with the classes of `table`, on a network whose links the harness
/// has not installed yet, with every link healthy: [`link`] returns the link
/// it is given, and records it as the pair's underlying link, until [`start`].
/// The run counts as slowed ([`slowed_run`]) from here.
///
/// With no armed plan, or an empty one, it does nothing.
pub fn prepare(table: &'static ClassTable) {
    attach(table);
    ACTIVE.with_borrow_mut(|active| {
        if let Some(active) = active {
            active.phase = Some(SlowPhase::LeadIn);
        }
    });
}

/// The second step after [`prepare`], in the fault phase that starts at
/// `onset`: fits the spells into `window` ([`SlowPlan::fit_spells`]), so that
/// each one starts and ends within `window` from `onset`; slows the links now
/// installed, each directed pair of `participants` that is an edge of
/// `baseline` and that `partition` (the cut active now, if any) leaves
/// connected, from its underlying link or else its baseline link, updating
/// only links that exist; and starts the spells, with times counted from
/// `onset`. A spell swap whose time has passed when the spell task starts (the
/// run set up other faults after `onset`) runs at its first poll.
///
/// Without a plan attached by [`prepare`], or once it has started, it does
/// nothing and creates no context.
pub async fn start<P: Array>(
    context: &deterministic::Context,
    oracle: &Oracle<P, deterministic::Context>,
    participants: &[P],
    baseline: &BaselineTopology,
    partition: Option<&SetPartition>,
    onset: SystemTime,
    window: Duration,
) {
    let Some(slowed) = ACTIVE.with_borrow_mut(|active| {
        let active = active
            .as_mut()
            .filter(|active| active.phase == Some(SlowPhase::LeadIn))?;
        active.plan.fit_spells(window);
        active.phase = Some(SlowPhase::FaultPhase);
        let mut slowed = Vec::new();
        for (sender, receiver) in baseline.iter().map(|(edge, _)| edge) {
            if sender >= participants.len()
                || receiver >= participants.len()
                || active.plan.class(sender, receiver) == 0
                || partition.is_some_and(|p| !p.connected(sender, receiver))
            {
                continue;
            }
            let base = active
                .underlying(sender, receiver)
                .or_else(|| baseline.link(sender, receiver))
                .cloned()
                .expect("an edge of the baseline has a link");
            slowed.push((sender, receiver, base));
        }
        Some(slowed)
    }) else {
        return;
    };
    // An update never adds a link, so a pair cut meanwhile stays cut.
    for (sender, receiver, base) in slowed {
        match oracle
            .update_link(
                participants[sender].clone(),
                participants[receiver].clone(),
                link(sender, receiver, &base),
            )
            .await
        {
            Ok(()) | Err(Error::LinkMissing) => {}
            Err(error) => panic!("slowing a link failed: {error:?}"),
        }
    }
    spawn_spells(context, oracle, participants, Some(onset));
}

/// Whether this run attached a plan that slows a link. Checks that assume no
/// network fault read it. False outside [`Slowed::run`].
pub fn slowed_run() -> bool {
    ACTIVE.with_borrow(Option::is_some)
}

/// The slowest link the active plan can make of `base` before GST: `base` with
/// the largest latency and the largest jitter that any pair's class adds, and
/// the largest extra latency of any spell. Without an active plan, `base`.
pub fn slowest(base: &Link) -> Link {
    ACTIVE.with_borrow(|active| {
        let Some(active) = active else {
            return base.clone();
        };
        let nodes = active.plan.nodes();
        let (latency, jitter) = (0..nodes)
            .flat_map(|sender| (0..nodes).map(move |receiver| (sender, receiver)))
            .map(|(sender, receiver)| {
                active.table[usize::from(active.plan.class(sender, receiver))]
            })
            .fold(
                (Duration::ZERO, Duration::ZERO),
                |(latency, jitter), delta| (latency.max(delta.latency), jitter.max(delta.jitter)),
            );
        let extra = active
            .plan
            .spells
            .iter()
            .map(|spell| spell.extra)
            .max()
            .unwrap_or_default();
        Link {
            latency: base.latency + latency + extra,
            jitter: base.jitter + jitter,
            success_rate: base.success_rate,
        }
    })
}

/// The link to install from participant `sender` to participant `receiver` in
/// place of `base`, the link the harness would install without slow links.
///
/// Without an attached plan it is `base`. Before [`gst`] it is `base` slowed by
/// the pair's class plus the extra latency of the pair's active spell, and
/// `base` becomes the pair's underlying link. After [`gst`] it is the pair's
/// underlying link, or `base` for a pair that had none. After [`gst_to_heal`]
/// it is `base`.
///
/// For a plan attached with [`prepare`] it is `base` before [`start`], as
/// above from [`start`] to [`gst`], and `base` after [`gst`]; before [`gst`]
/// `base` becomes the pair's underlying link.
pub fn link(sender: usize, receiver: usize, base: &Link) -> Link {
    let Some((link, after_gst)) = resolve(sender, receiver, base) else {
        return base.clone();
    };
    record(sender, receiver, &link, after_gst, None);
    link
}

/// The link [`link`] returns for the pair from `sender` to `receiver` in place
/// of `base`, without recording it in [`log`] and without making `base` the
/// pair's underlying link: the link a fault that changes the pair's link on
/// top of the slow links (a gray failure) starts from.
pub fn current(sender: usize, receiver: usize, base: &Link) -> Link {
    ACTIVE.with_borrow(|active| {
        active.as_ref().map_or_else(
            || base.clone(),
            |active| active.resolve(sender, receiver, base).0,
        )
    })
}

/// The link [`link`] returns, and whether it is after [`gst`], without
/// recording it in [`log`]; before [`gst`], `base` becomes the pair's
/// underlying link. `None` without an attached plan.
fn resolve(sender: usize, receiver: usize, base: &Link) -> Option<(Link, bool)> {
    ACTIVE.with_borrow_mut(|active| {
        let active = active.as_mut()?;
        let (link, underlying) = active.resolve(sender, receiver, base);
        if underlying && let Some(slot) = active.slot(sender, receiver) {
            active.underlying[slot] = Some(base.clone());
        }
        Some((link, active.after_gst))
    })
}

/// Installs on the pair from `sender` to `receiver` of `participants` the
/// link [`link`] returns for `base`, with a gray failure's degradation on top
/// while it degrades the pair ([`crate::gray_failure::over`]): updates the
/// pair's link in place, so in-flight traffic is preserved, or adds it when
/// the pair has none. [`log`] records the slow link without the degradation.
///
/// A spell that starts or ends, or a gray failure that degrades or opens the
/// pair, after the failed update and before the add finds no link to update,
/// so the pair's link is then updated once more to the current one when that
/// differs from the link added; [`log`] gets the slow link again only when it
/// changed. A spell's start or
/// end records its extra latency and sends its update in one step, as this
/// function computes each link and sends it, so the simulator applies them in
/// that order and the pair ends on its current link: spells and the repairs
/// of cuts and crashes commute.
pub async fn install<P: Array, E: Clock>(
    oracle: &Oracle<P, E>,
    participants: &[P],
    sender: usize,
    receiver: usize,
    base: &Link,
) -> Result<(), Error> {
    let (from, to) = (participants[sender].clone(), participants[receiver].clone());
    let slow_link = link(sender, receiver, base);
    let installed = crate::gray_failure::over(sender, receiver, &slow_link);
    match oracle
        .update_link(from.clone(), to.clone(), installed.clone())
        .await
    {
        Err(Error::LinkMissing) => {}
        other => return other,
    }
    oracle
        .add_link(from.clone(), to.clone(), installed.clone())
        .await?;
    let now = resolve(sender, receiver, base);
    let current = now.as_ref().map_or(base, |(link, _)| link);
    let degraded = crate::gray_failure::over(sender, receiver, current);
    let speed = |link: &Link| (link.latency, link.jitter, link.success_rate);
    if speed(&degraded) == speed(&installed) {
        return Ok(());
    }
    if let Some((current, after_gst)) = &now
        && speed(current) != speed(&slow_link)
    {
        record(sender, receiver, current, *after_gst, None);
    }
    oracle.update_link(from, to, degraded).await
}

/// Appends one link to [`log`].
fn record(sender: usize, receiver: usize, link: &Link, after_gst: bool, spell: Option<Duration>) {
    LOG.with_borrow_mut(|log| {
        log.push(LinkCall {
            sender,
            receiver,
            latency: link.latency,
            jitter: link.jitter,
            success_rate: link.success_rate,
            after_gst,
            spell,
        });
    });
}

/// The class link of the pair from `sender` to `receiver`: its underlying link
/// slowed by its class. `None` for a pair with no underlying link.
fn class_link(sender: usize, receiver: usize) -> Option<Link> {
    ACTIVE.with_borrow(|active| {
        let active = active.as_ref()?;
        let underlying = active.underlying(sender, receiver)?;
        Some(active.table[usize::from(active.plan.class(sender, receiver))].apply(underlying))
    })
}

/// Starts the slow spells of the attached plan on the links of `participants`
/// that the harness has installed. Times count from the start of the spell
/// task, one runtime cycle or more after this call ([`spells_origin`]).
///
/// Call it once, after the harness installed its links for the time before
/// GST (a static cut included). A spell on a pair with no link, such as a pair
/// a cut separates, changes no link, and a link the harness installs through
/// [`link`] while a spell lasts, such as one a cut or a crash re-adds, carries
/// the spell's extra latency: spells, cuts and crashes commute. A spell that
/// is still on at [`gst`] keeps its link until the heal replaces it.
///
/// Without an attached plan, or one without spells, it does nothing and
/// creates no context.
pub fn spells<P: Array>(
    context: &deterministic::Context,
    oracle: &Oracle<P, deterministic::Context>,
    participants: &[P],
) {
    spawn_spells(context, oracle, participants, None);
}

/// [`spells`] with its times counted from `origin`, or with `None` from the
/// start of the spell task.
fn spawn_spells<P: Array>(
    context: &deterministic::Context,
    oracle: &Oracle<P, deterministic::Context>,
    participants: &[P],
    origin: Option<SystemTime>,
) {
    let Some((spells, churn)) = ACTIVE.with_borrow(|active| {
        active
            .as_ref()
            .filter(|active| !active.plan.spells.is_empty())
            .map(|active| (active.plan.spells.clone(), active.plan.churn))
    }) else {
        return;
    };
    let (stop, stopped) = oneshot::channel();
    let oracle = oracle.clone();
    let participants = participants.to_vec();
    let handle = context.child("spells").spawn(move |context| {
        run_spells(
            context,
            oracle,
            participants,
            spells,
            churn,
            origin,
            stopped,
        )
    });
    SPELLS.set(Some(Spells { stop, handle }));
}

/// Swaps the links of `spells` in time order, until `stopped` fires. A swap is
/// never stopped half done.
///
/// Each start and end first records the pair's extra latency, which [`link`]
/// adds for whoever installs the pair's link, and then updates the link if it
/// exists: a spell on a cut pair changes no link, and the cut's re-added link
/// carries the spell while it lasts. Times count from `origin`, or with `None`
/// from the task's first poll.
async fn run_spells<P: Array>(
    context: deterministic::Context,
    oracle: Oracle<P, deterministic::Context>,
    participants: Vec<P>,
    spells: Vec<Spell>,
    churn: Churn,
    origin: Option<SystemTime>,
    mut stopped: oneshot::Receiver<()>,
) {
    let origin = origin.unwrap_or_else(|| context.current());
    SPELLS_ORIGIN.set(Some(origin));
    // Each spell's start and end; at one time, ends come first.
    let mut events: Vec<(Duration, bool, usize)> = spells
        .iter()
        .enumerate()
        .flat_map(|(index, spell)| [(spell.start, true, index), (spell.end(), false, index)])
        .collect();
    events.sort();
    for (at, start, index) in events {
        let stop = select! {
            _ = &mut stopped => true,
            _ = context.sleep_until(origin + at) => false,
        };
        if stop {
            return;
        }
        let spell = &spells[index];
        let pair = (spell.sender, spell.receiver);
        let extra = match churn {
            Churn::Slow => spell.extra,
            Churn::LossOnly => Duration::ZERO,
        };
        ACTIVE.with_borrow_mut(|active| {
            if let Some(active) = active {
                if start {
                    active.active_extra.insert(pair, extra);
                } else {
                    active.active_extra.remove(&pair);
                }
            }
        });
        let (Some(class), Some(sender), Some(receiver)) = (
            class_link(spell.sender, spell.receiver),
            participants.get(spell.sender),
            participants.get(spell.receiver),
        ) else {
            continue;
        };
        let link = Link {
            latency: class.latency + if start { extra } else { Duration::ZERO },
            ..class
        };
        let installed = crate::gray_failure::over(spell.sender, spell.receiver, &link);
        if oracle
            .update_link(sender.clone(), receiver.clone(), installed)
            .await
            .is_ok()
        {
            let elapsed = context.current().duration_since(origin).unwrap_or_default();
            record(spell.sender, spell.receiver, &link, false, Some(elapsed));
        }
    }
}

/// Ends the slow links of this run at GST: stops the spells, after the swap in
/// progress, so that no spell starts later, and forgets the extra latency of
/// the spells still active. Call it before the heal: the heal's links then
/// pass through [`link`] and restore each pair's underlying link, or in a run
/// that attached its plan with [`prepare`] the heal's own link. Without an
/// attached plan it does nothing.
pub async fn gst() {
    if let Some(Spells { stop, handle }) = SPELLS.take() {
        stop.send_lossy(());
        let _ = handle.await;
    }
    ACTIVE.with_borrow_mut(|active| {
        if let Some(active) = active {
            active.after_gst = true;
            active.active_extra.clear();
            if active.phase.is_some() {
                active.phase = Some(SlowPhase::PostGst);
            }
        }
    });
}

/// [`gst`], after which [`link`] gives each pair the heal's own link instead of
/// its underlying link: a heal with a loss-free link then leaves no lossy pair,
/// a degraded one included. Without an attached plan it does nothing.
pub async fn gst_to_heal() {
    gst().await;
    ACTIVE.with_borrow_mut(|active| {
        if let Some(active) = active {
            active.heal_own = true;
        }
    });
}

/// The links [`link`] gave in the last slowed run on this thread, in order.
/// Cleared when [`Slowed::run`] starts.
pub fn log() -> Vec<LinkCall> {
    LOG.with_borrow(Clone::clone)
}

/// The instant the spell times of [`log`] count from: the origin of the last
/// spell task on this thread, or `None` before one starts. Cleared when
/// [`Slowed::run`] starts.
pub fn spells_origin() -> Option<SystemTime> {
    SPELLS_ORIGIN.get()
}

/// Checks the links of a run of `plan` with the classes of `table`, as [`log`]
/// gives them: before GST the last link that [`link`] gave each directed pair
/// among the plan's participants is `underlying(sender, receiver)`
/// slowed by the pair's class, and after GST each pair gets
/// `underlying(sender, receiver)` exactly once.
///
/// # Panics
///
/// Panics if a link differs, if a pair has no link before GST, or if a pair is
/// not restored exactly once after it.
pub fn check_log(
    log: &[LinkCall],
    plan: &SlowPlan,
    table: &ClassTable,
    underlying: impl Fn(usize, usize) -> Link,
) {
    check_log_healed(log, plan, table, &underlying, &underlying);
}

/// [`check_log`] for a run that ends the slow links with [`gst_to_heal`]: after
/// GST each pair gets `healed(sender, receiver)` exactly once.
///
/// # Panics
///
/// Panics as [`check_log`] does.
pub fn check_log_healed(
    log: &[LinkCall],
    plan: &SlowPlan,
    table: &ClassTable,
    underlying: impl Fn(usize, usize) -> Link,
    healed: impl Fn(usize, usize) -> Link,
) {
    let speed = |link: &Link| (link.latency, link.jitter, link.success_rate);
    let logged = |call: &LinkCall| (call.latency, call.jitter, call.success_rate);
    let mut pairs = 0;
    let nodes = plan.nodes();
    for sender in 0..nodes {
        for receiver in (0..nodes).filter(|receiver| *receiver != sender) {
            pairs += 1;
            let base = underlying(sender, receiver);
            let class = usize::from(plan.class(sender, receiver));
            let of_pair = log
                .iter()
                .filter(|call| call.sender == sender && call.receiver == receiver);
            let last = of_pair
                .clone()
                .rfind(|call| !call.after_gst && call.spell.is_none())
                .unwrap_or_else(|| panic!("{sender}->{receiver} has no link before GST"));
            assert_eq!(
                logged(last),
                speed(&table[class].apply(&base)),
                "{sender}->{receiver} before GST"
            );
            let restored: Vec<_> = of_pair.filter(|call| call.after_gst).collect();
            assert_eq!(restored.len(), 1, "{sender}->{receiver} after GST");
            assert_eq!(
                logged(restored[0]),
                speed(&healed(sender, receiver)),
                "{sender}->{receiver} after GST"
            );
        }
    }
    assert_eq!(log.iter().filter(|call| call.after_gst).count(), pairs);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FuzzInput, N4F1C3, PublicKeyOf, clog, default_link, degraded_link, ingress,
        setup_baseline_network, setup_network,
        simplex::SimplexCertificateMock,
        utils::{Partition, apply_partition, apply_partition_over_topology},
    };
    use commonware_codec::Encode as _;
    use commonware_p2p::{
        Receiver as _, Recipients, Sender as _,
        utils::{codec::WrappedBackgroundReceiver, mocks::NoopBlocker},
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::Runner as _;
    use commonware_utils::{probability, sync::Mutex};
    use std::{collections::BTreeSet, sync::Arc};

    /// The leader timeout of every target that uses slow links.
    const LEADER_TIMEOUT: Duration = Duration::from_secs(1);

    /// A run nested in another on the thread leaves the enclosing run's plan
    /// and attached plan as it found them, and the outermost run ends with
    /// nothing armed.
    #[test]
    fn a_nested_run_leaves_the_outer_run_slowed() {
        let classes = [[0, 1, 1, 1], [1, 0, 1, 1], [1, 1, 0, 1], [1, 1, 1, 0]];
        Slowed::new((), SlowPlan::new(classes)).run(|()| {
            attach(&SIMPLEX_CLASSES);
            assert!(armed() && slowed_run());
            Slowed::new((), SlowPlan::default()).run(|()| {
                attach(&SIMPLEX_CLASSES);
                assert!(!armed() && !slowed_run());
            });
            assert!(armed() && slowed_run());
        });
        assert!(!armed() && !slowed_run());
    }

    /// [`current`] neither records a link nor changes the pair's underlying
    /// link: after a degraded link went through [`link`], the current link of
    /// the loss-free link leaves the degraded one underneath, so a slow spell
    /// still starts from it.
    #[test]
    fn the_current_link_leaves_the_underlying_link() {
        let classes = [[0, 1, 1, 1], [1, 0, 1, 1], [1, 1, 0, 1], [1, 1, 1, 0]];
        Slowed::new((), SlowPlan::new(classes)).run(|()| {
            attach(&SIMPLEX_CLASSES);
            let degraded = degraded_link();
            let installed = link(1, 0, &degraded);
            let logged = log().len();
            let _ = current(1, 0, &default_link());
            assert_eq!(log().len(), logged);
            let class = class_link(1, 0).expect("the pair has an underlying link");
            assert_eq!(class.success_rate, degraded.success_rate);
            assert_eq!(
                (class.latency, class.jitter),
                (installed.latency, installed.jitter)
            );
        });
    }

    /// The marshal targets' underlying link (`commonware_consensus` marshal
    /// harness `LINK`).
    fn marshal_link() -> Link {
        Link {
            latency: Duration::from_millis(100),
            jitter: Duration::from_millis(1),
            success_rate: probability!(1.0),
        }
    }

    fn speed(link: &Link) -> (Duration, Duration, Probability) {
        (link.latency, link.jitter, link.success_rate)
    }

    #[test]
    fn class_tables_give_the_planned_links() {
        let ms = Duration::from_millis;
        let simplex: Vec<_> = SIMPLEX_CLASSES
            .iter()
            .map(|delta| speed(&delta.apply(&default_link())))
            .collect();
        let one = probability!(1.0);
        assert_eq!(
            simplex,
            [
                (ms(10), ms(1), one),
                (ms(50), ms(10), one),
                (ms(150), ms(30), one),
                (ms(400), ms(80), one),
            ]
        );
        let marshal: Vec<_> = MARSHAL_CLASSES
            .iter()
            .map(|delta| speed(&delta.apply(&marshal_link())))
            .collect();
        assert_eq!(
            marshal,
            [
                (ms(100), ms(1), one),
                (ms(150), ms(10), one),
                (ms(250), ms(30), one),
                (ms(400), ms(60), one),
            ]
        );
        // On a degraded edge a class keeps the success rate.
        let degraded = SIMPLEX_CLASSES[3].apply(&degraded_link());
        assert_eq!(speed(&degraded), (ms(440), ms(129), probability!(0.6)));
        assert_eq!(
            speed(&MARSHAL_CLASSES[3].apply(&degraded_link())),
            (ms(350), ms(109), probability!(0.6))
        );
    }

    /// The slowest class stays below the leader timeout at its mean plus three
    /// deviations, on ordinary and on degraded links.
    #[test]
    fn slowest_class_stays_below_the_leader_timeout() {
        for (table, base) in [
            (&SIMPLEX_CLASSES, default_link()),
            (&SIMPLEX_CLASSES, degraded_link()),
            (&MARSHAL_CLASSES, marshal_link()),
            (&MARSHAL_CLASSES, degraded_link()),
        ] {
            let slowest = table[CLASSES - 1].apply(&base);
            assert!(slowest.latency + 3 * slowest.jitter < LEADER_TIMEOUT);
        }
    }

    /// A plan of four participants decodes as [`SlowPlan::draw`] does, and the
    /// empty input gives the empty plan at every size.
    #[test]
    fn a_four_node_draw_is_the_default_draw() {
        for seed in 0u16..512 {
            let data = seed.to_le_bytes();
            assert_eq!(SlowPlan::draw_for(NODES, &data), SlowPlan::draw(&data));
        }
        for nodes in 2..=MAX_PARTITION_NODES {
            assert_eq!(SlowPlan::draw_for(nodes, &[]), SlowPlan::default());
        }
    }

    /// A plan of seven participants has a class on each of its 42 directed
    /// pairs and spells on pairs past the first four.
    #[test]
    fn a_seven_node_draw_covers_its_pairs() {
        let plans: Vec<SlowPlan> = (0u16..2000)
            .map(|seed| SlowPlan::draw_for(7, &seed.to_le_bytes()))
            .collect();
        let mut pairs = 0;
        for sender in 0..7 {
            assert!(plans.iter().all(|plan| plan.class(sender, sender) == 0));
            for receiver in (0..7).filter(|receiver| *receiver != sender) {
                let drawn: BTreeSet<u8> = plans
                    .iter()
                    .map(|plan| plan.class(sender, receiver))
                    .collect();
                assert_eq!(drawn.len(), CLASSES, "{sender}->{receiver}");
                pairs += 1;
            }
        }
        assert_eq!(pairs, 42);
        assert!(plans.iter().all(|plan| plan.nodes() == 7));
        assert!(
            plans
                .iter()
                .flat_map(SlowPlan::spells)
                .any(|spell| spell.sender >= NODES && spell.receiver >= NODES)
        );
        assert!(plans.iter().all(|plan| plan.class(0, 7) == 0));
    }

    /// Spells may name any participant of the plan, and none past it.
    #[test]
    fn spells_take_every_participant_of_the_plan() {
        let spell = |sender, receiver| Spell {
            sender,
            receiver,
            start: Duration::ZERO,
            length: Duration::from_millis(5),
            extra: Duration::from_millis(1),
        };
        let rows = vec![vec![0u8; 7]; 7];
        let plan = SlowPlan::new_for(7, rows.clone()).with_spells(vec![spell(4, 6), spell(6, 5)]);
        assert_eq!(plan.spells().len(), 2);
        let past =
            std::panic::catch_unwind(|| SlowPlan::new_for(7, rows).with_spells(vec![spell(7, 0)]));
        assert!(past.is_err());
    }

    #[test]
    fn draw_covers_every_class_on_every_pair() {
        assert!(SlowPlan::draw(&[]).is_empty());
        assert_eq!(SlowPlan::draw(&[7, 9]), SlowPlan::draw(&[7, 9]));
        let plans: Vec<SlowPlan> = (0u16..2000)
            .map(|seed| SlowPlan::draw(&seed.to_le_bytes()))
            .collect();
        for sender in 0..NODES {
            assert!(plans.iter().all(|plan| plan.class(sender, sender) == 0));
            for receiver in (0..NODES).filter(|receiver| *receiver != sender) {
                let drawn: std::collections::BTreeSet<u8> = plans
                    .iter()
                    .map(|plan| plan.class(sender, receiver))
                    .collect();
                assert_eq!(drawn.len(), CLASSES, "{sender}->{receiver}");
            }
        }
        // Only the last bytes count.
        let mut long = vec![0xAA; 64];
        let plan = SlowPlan::draw(&long);
        long[..64 - PLAN_TAIL_BYTES].fill(0x55);
        assert_eq!(SlowPlan::draw(&long), plan);
    }

    #[test]
    fn minimal_input_has_the_empty_plan() {
        assert!(Slowed::<[u8; 4]>::plan_of(&[1, 2, 3, 4]).is_empty());
        let longer = (0u8..=u8::MAX)
            .filter(|byte| !Slowed::<[u8; 4]>::plan_of(&[1, 2, 3, 4, *byte]).is_empty())
            .count();
        assert!(longer > 250, "{longer}");
        let empty = Slowed::<FuzzInput>::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
        assert!(empty.plan.is_empty());
    }

    #[test]
    fn slowed_input_decodes_its_inner_input() {
        let data: Vec<u8> = (0..200u8).collect();
        let slowed = Slowed::<FuzzInput>::arbitrary_take_rest(Unstructured::new(&data)).unwrap();
        let plain = FuzzInput::arbitrary_take_rest(Unstructured::new(&data)).unwrap();
        assert_eq!(format!("{:?}", slowed.inner), format!("{plain:?}"));
        assert_eq!(slowed.plan, SlowPlan::draw(&data));
    }

    #[test]
    fn link_overlays_the_class_until_gst_and_then_restores() {
        let mut classes = [[0u8; NODES]; NODES];
        classes[0][1] = 3;
        classes[3][0] = 1;
        let plan = SlowPlan::new(classes);
        let degraded = degraded_link();
        let out_of_plan = NODES;
        let calls = Slowed { inner: (), plan }.run(|()| {
            // Unattached: every link passes.
            assert_eq!(speed(&link(0, 1, &default_link())), speed(&default_link()));
            assert!(!slowed_run());
            attach(&SIMPLEX_CLASSES);
            assert!(slowed_run());
            let slow = link(0, 1, &default_link());
            assert_eq!(
                speed(&slow),
                speed(&SIMPLEX_CLASSES[3].apply(&default_link()))
            );
            assert_eq!(speed(&link(1, 0, &default_link())), speed(&default_link()));
            // A later base becomes the underlying link; the class still applies.
            let slow = link(3, 0, &degraded);
            assert_eq!(speed(&slow), speed(&SIMPLEX_CLASSES[1].apply(&degraded)));
            assert_eq!(speed(&link(0, out_of_plan, &degraded)), speed(&degraded));
            futures::executor::block_on(gst());
            // The heal's link is replaced by each pair's underlying one.
            assert_eq!(speed(&link(0, 1, &default_link())), speed(&default_link()));
            assert_eq!(speed(&link(3, 0, &default_link())), speed(&degraded));
            // A pair that had no link before GST takes the heal's link.
            assert_eq!(speed(&link(2, 1, &default_link())), speed(&default_link()));
            log()
        });
        assert!(!slowed_run());
        let after: Vec<bool> = calls.iter().map(|call| call.after_gst).collect();
        assert_eq!(after, [false, false, false, false, true, true, true]);
    }

    /// A plan of [`MAX_PARTITION_NODES`] participants slows the pairs past
    /// the first four by their classes until GST, bounds them by `slowest`,
    /// leaves a pair past the plan alone, and restores each pair's underlying
    /// link after GST.
    #[test]
    fn a_plan_of_eight_slows_every_pair_until_gst() {
        let nodes = MAX_PARTITION_NODES;
        let mut classes = vec![vec![0u8; nodes]; nodes];
        classes[5][7] = 3;
        classes[7][4] = 1;
        let plan = SlowPlan::new_for(nodes, classes);
        let degraded = degraded_link();
        let underlying = |sender: usize, receiver: usize| {
            if (sender, receiver) == (7, 4) {
                degraded.clone()
            } else {
                default_link()
            }
        };
        let calls = Slowed::new((), plan.clone()).run(|()| {
            attach(&SIMPLEX_CLASSES);
            assert_eq!(
                speed(&slowest(&default_link())),
                speed(&SIMPLEX_CLASSES[3].apply(&default_link()))
            );
            for sender in 0..nodes {
                for receiver in (0..nodes).filter(|receiver| *receiver != sender) {
                    let class = usize::from(plan.class(sender, receiver));
                    let base = underlying(sender, receiver);
                    assert_eq!(
                        speed(&link(sender, receiver, &base)),
                        speed(&SIMPLEX_CLASSES[class].apply(&base)),
                        "{sender}->{receiver}"
                    );
                }
            }
            assert_eq!(speed(&link(0, nodes, &degraded)), speed(&degraded));
            futures::executor::block_on(gst());
            for sender in 0..nodes {
                for receiver in (0..nodes).filter(|receiver| *receiver != sender) {
                    assert_eq!(
                        speed(&link(sender, receiver, &default_link())),
                        speed(&underlying(sender, receiver)),
                        "{sender}->{receiver} after GST"
                    );
                }
            }
            log()
        });
        check_log(&calls, &plan, &SIMPLEX_CLASSES, underlying);
    }

    #[test]
    fn empty_plan_attaches_nothing() {
        Slowed {
            inner: (),
            plan: SlowPlan::default(),
        }
        .run(|()| {
            attach(&SIMPLEX_CLASSES);
            assert!(!slowed_run());
            assert_eq!(
                speed(&link(0, 1, &degraded_link())),
                speed(&degraded_link())
            );
            assert!(log().is_empty());
        });
    }

    #[test]
    fn draw_gives_spells_within_their_bounds() {
        let ms = Duration::from_millis;
        let mut counts = BTreeSet::new();
        let mut lengths = BTreeSet::new();
        let mut largest = Duration::ZERO;
        for seed in 0u16..2000 {
            let plan = SlowPlan::draw(&seed.to_le_bytes());
            assert!(
                plan.spells()
                    .windows(2)
                    .all(|pair| pair[0].start <= pair[1].start)
            );
            for sender in 0..NODES {
                for receiver in (0..NODES).filter(|receiver| *receiver != sender) {
                    let pair: Vec<&Spell> = plan
                        .spells()
                        .iter()
                        .filter(|spell| (spell.sender, spell.receiver) == (sender, receiver))
                        .collect();
                    counts.insert(pair.len());
                    assert!(pair.windows(2).all(|two| two[0].end() <= two[1].start));
                }
            }
            for spell in plan.spells() {
                assert!(spell.start < FAULT_PHASE, "{spell:?}");
                assert_eq!(spell.start.subsec_nanos() % 1_000_000, 0, "{spell:?}");
                assert_eq!(spell.extra.subsec_nanos() % 1_000_000, 0, "{spell:?}");
                assert!(
                    spell.extra >= ms(1) && spell.extra <= ms(5_000),
                    "{spell:?}"
                );
                lengths.insert(spell.length);
                largest = largest.max(spell.extra);
            }
        }
        assert!(
            counts.is_superset(&BTreeSet::from([0, 1, 3, 10])),
            "{counts:?}"
        );
        assert!(counts.iter().all(|count| *count <= 10), "{counts:?}");
        assert_eq!(lengths, BTreeSet::from([ms(5), ms(20), ms(50), ms(100)]));
        assert!(largest > ms(2_500), "{largest:?}");
    }

    /// Fitted spells keep their pairs and extra latencies, start and end
    /// within the window, keep a positive length and never overlap on a pair;
    /// the classes and the churn are kept, and a plan fits once. The whole
    /// fault phase changes nothing, and an empty window removes the spells.
    #[test]
    fn fitted_spells_end_by_the_window_without_overlap() {
        let ms = Duration::from_millis;
        let mut kept = 0;
        for seed in 0u16..1000 {
            let plan = SlowPlan::draw(&seed.to_le_bytes().repeat(4));
            for window in [
                Duration::from_micros(500),
                ms(1),
                ms(999),
                ms(1_000),
                ms(5_000),
            ] {
                let mut fitted = plan.clone();
                fitted.fit_spells(window);
                assert_eq!(fitted.classes, plan.classes);
                assert_eq!(fitted.churn, plan.churn);
                assert!(fitted.spells().len() <= plan.spells().len());
                kept += fitted.spells().len();
                for spell in fitted.spells() {
                    assert!(
                        !spell.length.is_zero() && spell.end() <= window,
                        "{spell:?}"
                    );
                    assert!(
                        plan.spells().iter().any(|drawn| (
                            drawn.sender,
                            drawn.receiver,
                            drawn.extra
                        ) == (
                            spell.sender,
                            spell.receiver,
                            spell.extra
                        )),
                        "{spell:?}"
                    );
                }
                // A valid plan: sorted, with no overlap on a pair.
                let _ = SlowPlan::default().with_spells(fitted.spells().to_vec());
                // A second fit into the same window, or a longer one, scales
                // nothing.
                let mut again = fitted.clone();
                again.fit_spells(window);
                again.fit_spells(FAULT_PHASE);
                assert_eq!(again, fitted);
            }
            let mut whole = plan.clone();
            whole.fit_spells(FAULT_PHASE);
            assert_eq!(whole, plan);
            let mut empty = plan.clone();
            empty.fit_spells(Duration::ZERO);
            assert!(empty.spells().is_empty() && empty.classes == plan.classes);
        }
        assert!(kept > 0);
    }

    /// A plan attached by [`prepare`] keeps every link healthy until
    /// [`start`], gives the class links from then on and the heal's own link
    /// after [`gst`]. Each base before GST becomes the pair's underlying link.
    #[test]
    fn a_prepared_plan_slows_only_its_fault_phase() {
        let mut classes = [[0u8; NODES]; NODES];
        classes[0][1] = 3;
        let plan = SlowPlan::new(classes);
        let degraded = degraded_link();
        Slowed { inner: (), plan }.run(|()| {
            assert!(armed());
            deterministic::Runner::seeded(1).start(|mut context| async move {
                let baseline = BaselineTopology::full_mesh(NODES, &default_link());
                let (oracle, participants, _, _registrations) = setup_baseline_network::<
                    SimplexCertificateMock,
                >(
                    &mut context, N4F1C3, &baseline
                )
                .await;
                assert!(slowed_run());
                assert_eq!(log().len(), NODES * (NODES - 1));
                assert!(
                    log()
                        .iter()
                        .all(|call| speed_of(call) == speed(&default_link()))
                );
                start(
                    &context,
                    &oracle,
                    &participants,
                    &baseline,
                    None,
                    context.current(),
                    FAULT_PHASE,
                )
                .await;
                let slowed = log().last().cloned().expect("the slow pair was slowed");
                assert_eq!((slowed.sender, slowed.receiver), (0, 1));
                assert_eq!(
                    speed_of(&slowed),
                    speed(&SIMPLEX_CLASSES[3].apply(&default_link()))
                );
                gst().await;
                assert_eq!(speed(&link(0, 1, &degraded)), speed(&degraded));
            });
        });
    }

    /// No link that [`link`] gives in the fault phase, with or without a
    /// spell on its pair, is slower than [`slowest`] of its base link.
    #[test]
    fn slowest_bounds_every_link_of_the_fault_phase() {
        for seed in 0u16..1000 {
            let plan = SlowPlan::draw(&seed.to_le_bytes().repeat(4));
            let spells: Vec<Option<Spell>> = std::iter::once(None)
                .chain(plan.spells().iter().copied().map(Some))
                .collect();
            for spell in spells {
                ACTIVE.set(Some(Active {
                    plan: plan.clone(),
                    table: &SIMPLEX_CLASSES,
                    underlying: vec![None; plan.nodes() * plan.nodes()],
                    after_gst: false,
                    heal_own: false,
                    phase: Some(SlowPhase::FaultPhase),
                    active_extra: spell
                        .map(|spell| ((spell.sender, spell.receiver), spell.extra))
                        .into_iter()
                        .collect(),
                }));
                for base in [default_link(), degraded_link()] {
                    let bound = slowest(&base);
                    for sender in 0..NODES {
                        for receiver in 0..NODES {
                            let given = link(sender, receiver, &base);
                            assert!(
                                given.latency <= bound.latency && given.jitter <= bound.jitter,
                                "seed {seed}: {given:?} above {bound:?}"
                            );
                        }
                    }
                }
            }
        }
        ACTIVE.set(None);
        assert_eq!(speed(&slowest(&default_link())), speed(&default_link()));
    }

    /// [`start`] counts the spells from the onset it is given, not from its
    /// call: a run that sets up other faults first still ends every spell by
    /// the onset plus the window. Here the call comes 500 ms after the onset,
    /// and a spell that ends with the window has swapped its pair on and back
    /// by then.
    #[test]
    fn started_spells_count_from_the_onset() {
        let ms = Duration::from_millis;
        let window = Duration::from_secs(2);
        let plan = SlowPlan::new([[0u8; NODES]; NODES]).with_spells(vec![Spell {
            sender: 0,
            receiver: 1,
            start: FAULT_PHASE - ms(1_500),
            length: ms(1_500),
            extra: ms(300),
        }]);
        Slowed { inner: (), plan }.run(|()| {
            deterministic::Runner::seeded(1).start(|mut context| async move {
                let baseline = BaselineTopology::full_mesh(NODES, &default_link());
                let (oracle, participants, _, _registrations) = setup_baseline_network::<
                    SimplexCertificateMock,
                >(
                    &mut context, N4F1C3, &baseline
                )
                .await;
                let onset = context.current();
                context.sleep(ms(500)).await;
                start(
                    &context,
                    &oracle,
                    &participants,
                    &baseline,
                    None,
                    onset,
                    window,
                )
                .await;
                context.sleep_until(onset + window + ms(100)).await;
                assert_eq!(spells_origin(), Some(onset));
                let swaps: Vec<Duration> = log().iter().filter_map(|call| call.spell).collect();
                assert_eq!(swaps.len(), 2, "{:?}", log());
                assert!(
                    swaps.iter().all(|at| *at <= window + ms(100)),
                    "window of {window:?}, swaps at {swaps:?}"
                );
            });
        });
    }

    fn speed_of(call: &LinkCall) -> (Duration, Duration, Probability) {
        (call.latency, call.jitter, call.success_rate)
    }

    /// The latencies installed on the pair from 0 to 1 by `until` ms by a
    /// spell of 300 ms extra from 1 to 2 s on its class-2 link, with the pair
    /// cut from `cut.0` to `cut.1` (a removed link that the cut's repair
    /// re-adds), and whether the pair had a link just before the repair. With
    /// `attached` the plan is attached by [`attach`] and its spells started by
    /// [`spells`], as in a marshal crash run; otherwise by [`prepare`] and
    /// [`start`].
    fn spell_under_cut(
        attached: bool,
        cut: Option<(u64, u64)>,
        until: u64,
    ) -> (Vec<Duration>, bool) {
        let ms = Duration::from_millis;
        let mut classes = [[0u8; NODES]; NODES];
        classes[0][1] = 2;
        let plan = SlowPlan::new(classes).with_spells(vec![Spell {
            sender: 0,
            receiver: 1,
            start: ms(1_000),
            length: ms(1_000),
            extra: ms(300),
        }]);
        Slowed { inner: (), plan }.run(|()| {
            deterministic::Runner::seeded(1).start(|mut context| async move {
                let baseline = BaselineTopology::full_mesh(NODES, &default_link());
                let (oracle, participants, _, _registrations) = if attached {
                    let mut input = FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
                    input.configuration = N4F1C3;
                    input.partition = Partition::Connected;
                    input.degraded_network = false;
                    setup_network::<SimplexCertificateMock>(&mut context, &input).await
                } else {
                    setup_baseline_network::<SimplexCertificateMock>(
                        &mut context,
                        N4F1C3,
                        &baseline,
                    )
                    .await
                };
                let origin = context.current();
                if attached {
                    spells(&context, &oracle, &participants);
                } else {
                    start(
                        &context,
                        &oracle,
                        &participants,
                        &baseline,
                        None,
                        context.current(),
                        FAULT_PHASE,
                    )
                    .await;
                }
                // {{0}, {1, 2, 3}}: cuts the pair.
                let partition = SetPartition::n4(4);
                assert!(!partition.connected(0, 1));
                let mut linked_while_cut = false;
                if let Some((from, to)) = cut {
                    context.sleep_until(origin + ms(from)).await;
                    apply_partition_over_topology(
                        &oracle,
                        &participants,
                        &baseline,
                        Some(&partition),
                    )
                    .await;
                    context.sleep_until(origin + ms(to - 1)).await;
                    linked_while_cut = oracle
                        .remove_link(participants[0].clone(), participants[1].clone())
                        .await
                        .is_ok();
                    context.sleep_until(origin + ms(to)).await;
                    apply_partition_over_topology(&oracle, &participants, &baseline, None).await;
                }
                context.sleep_until(origin + ms(until)).await;
                let latencies = log()
                    .iter()
                    .filter(|call| (call.sender, call.receiver) == (0, 1))
                    .map(|call| call.latency)
                    .collect();
                (latencies, linked_while_cut)
            })
        })
    }

    /// A spell and a cut of its pair commute: a spell that starts or ends
    /// while the pair is cut changes no link and never revives it, and the
    /// cut's repair installs the class link plus the extra latency of the
    /// spell active then. In every order the pair ends on its class link.
    #[test]
    fn spells_and_cuts_commute() {
        let ms = Duration::from_millis;
        let (healthy, class, slowed) = (ms(10), ms(150), ms(450));
        let plain = spell_under_cut(false, None, 3_000);
        assert_eq!(plain, (vec![healthy, class, slowed, class], false));
        for (cut, latencies) in [
            // Cut before the spell starts, repaired during it.
            ((500, 1_500), vec![healthy, class, slowed, class]),
            // Cut during the spell, repaired after it ends.
            ((1_500, 2_500), vec![healthy, class, slowed, class]),
            // Cut for the whole spell.
            ((500, 2_500), vec![healthy, class, class]),
            // Cut and repaired within the spell.
            ((1_200, 1_800), vec![healthy, class, slowed, slowed, class]),
        ] {
            assert_eq!(
                spell_under_cut(false, Some(cut), 3_000),
                (latencies, false),
                "{cut:?}"
            );
        }
    }

    /// [`spells_and_cuts_commute`] for a plan attached by [`attach`], whose
    /// classes apply from the network setup and whose spells [`spells`]
    /// starts, as in a marshal crash run: without a cut and with each cut of
    /// [`spells_and_cuts_commute`], the pair gets the same links as with a
    /// plan attached by [`prepare`] after that plan's lead-in, and has a link
    /// just before the repair exactly when that one has.
    #[test]
    fn attached_spells_and_cuts_commute() {
        for cut in [
            None,
            Some((500, 1_500)),
            Some((1_500, 2_500)),
            Some((500, 2_500)),
            Some((1_200, 1_800)),
        ] {
            let attached = spell_under_cut(true, cut, 3_000);
            let (mut prepared, linked_while_cut) = spell_under_cut(false, cut, 3_000);
            // The prepared plan's lead-in link, which its start slows.
            prepared.remove(0);
            assert_eq!(attached, (prepared, linked_while_cut), "{cut:?}");
        }
    }

    /// A cut's repair that comes as a spell on its pair starts or ends leaves
    /// the pair on the link it has without the cut, whether the plan was
    /// attached by [`attach`] or by [`prepare`]: a spell that starts or ends
    /// between the repair's failed update and its add finds no link to update,
    /// and the repair then installs the pair's current link. The repairs cover
    /// every millisecond from 10 ms before to 10 ms after each boundary of the
    /// spell, and each run is observed 500 ms after that boundary.
    #[test]
    fn a_repair_at_a_spell_boundary_installs_the_current_link() {
        for attached in [false, true] {
            for boundary in [1_000, 2_000] {
                let until = boundary + 500;
                let uncut = spell_under_cut(attached, None, until).0.last().copied();
                for repair in boundary - 10..=boundary + 10 {
                    let (latencies, _) = spell_under_cut(attached, Some((500, repair)), until);
                    assert_eq!(
                        latencies.last().copied(),
                        uncut,
                        "attached={attached}, repair at {repair} ms"
                    );
                }
            }
        }
    }

    /// In a plan attached by [`attach`], a link installed while a spell is
    /// active on its pair gets the class link plus the spell's extra latency,
    /// and other pairs keep their class link. [`gst`] forgets the extra
    /// latency: the heal then gets the pair's underlying link, or after
    /// [`gst_to_heal`] its own link, without it.
    #[test]
    fn attached_gst_clears_active_extra() {
        let extra = Duration::from_millis(300);
        let mut classes = [[0u8; NODES]; NODES];
        classes[0][1] = 2;
        classes[1][0] = 2;
        let (degraded, healthy) = (degraded_link(), default_link());
        let class = SIMPLEX_CLASSES[2].apply(&degraded);
        for heal_own in [false, true] {
            let plan = SlowPlan::new(classes);
            Slowed { inner: (), plan }.run(|()| {
                attach(&SIMPLEX_CLASSES);
                assert_eq!(speed(&link(0, 1, &degraded)), speed(&class));
                ACTIVE.with_borrow_mut(|active| {
                    let active = active.as_mut().expect("attached");
                    active.active_extra.insert((0, 1), extra);
                });
                assert_eq!(
                    speed(&link(0, 1, &degraded)),
                    (class.latency + extra, class.jitter, class.success_rate)
                );
                assert_eq!(speed(&link(1, 0, &degraded)), speed(&class));
                if heal_own {
                    futures::executor::block_on(gst_to_heal());
                } else {
                    futures::executor::block_on(gst());
                }
                assert!(ACTIVE.with_borrow(|active| {
                    active.as_ref().expect("attached").active_extra.is_empty()
                }));
                let healed = if heal_own { &healthy } else { &degraded };
                assert_eq!(speed(&link(0, 1, &healthy)), speed(healed));
                assert_eq!(speed(&link(1, 0, &healthy)), speed(healed));
            });
        }
    }

    /// [`start`] only updates links: a pair it reads as linked, but that a cut
    /// removed after that read, stays unlinked. With the link in place the
    /// same start keeps it.
    #[test]
    fn start_never_revives_a_cut_link() {
        let linked_after_start = |cut: bool| {
            let mut classes = [[0u8; NODES]; NODES];
            classes[0][1] = 3;
            let plan = SlowPlan::new(classes);
            Slowed { inner: (), plan }.run(|()| {
                deterministic::Runner::seeded(1).start(|mut context| async move {
                    let baseline = BaselineTopology::full_mesh(NODES, &default_link());
                    let (oracle, participants, _, _registrations) =
                        setup_baseline_network::<SimplexCertificateMock>(
                            &mut context,
                            N4F1C3,
                            &baseline,
                        )
                        .await;
                    let (from, to) = (participants[0].clone(), participants[1].clone());
                    if cut {
                        oracle.remove_link(from.clone(), to.clone()).await.unwrap();
                    }
                    start(
                        &context,
                        &oracle,
                        &participants,
                        &baseline,
                        None,
                        context.current(),
                        FAULT_PHASE,
                    )
                    .await;
                    oracle.remove_link(from, to).await.is_ok()
                })
            })
        };
        assert!(linked_after_start(false));
        assert!(!linked_after_start(true));
    }

    #[test]
    #[should_panic(expected = "overlapping spell")]
    fn overlapping_spells_on_a_pair_are_refused() {
        let spell = |start| Spell {
            sender: 0,
            receiver: 1,
            start: Duration::from_millis(start),
            length: Duration::from_millis(20),
            extra: Duration::from_millis(1),
        };
        let _ = SlowPlan::default().with_spells(vec![spell(0), spell(10)]);
    }

    /// One message node 1 received from node 0: its channel (0 for votes, 1 for
    /// certificates), its bytes, and when it arrived, from [`spells`].
    type Arrival = (u64, Vec<u8>, Duration);

    /// Runs a connected Simplex network of four ([`setup_network`]) with `plan`
    /// armed and its spells started. Node 0 sends each of `sends`, a time from
    /// [`spells`], a channel and bytes, to node 1, which reads both channels
    /// until `until`. At `gst_at`, when given, the run calls [`gst`] and heals
    /// with the default link. Returns what node 1 received and [`log`].
    fn spell_world(
        plan: SlowPlan,
        sends: Vec<(Duration, u64, &'static [u8])>,
        gst_at: Option<Duration>,
        until: Duration,
    ) -> (Vec<Arrival>, Vec<LinkCall>) {
        Slowed { inner: (), plan }.run(|()| {
            deterministic::Runner::seeded(1).start(|mut context| async move {
                let mut input = FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
                input.configuration = N4F1C3;
                input.partition = Partition::Connected;
                input.degraded_network = false;
                let (oracle, participants, _, mut registrations) =
                    setup_network::<SimplexCertificateMock>(&mut context, &input).await;
                spells(&context, &oracle, &participants);
                let origin = context.current();
                let ((mut votes, _), (mut certificates, _), _) =
                    registrations.remove(&participants[0]).unwrap();
                let ((_, mut vote_inbox), (_, mut certificate_inbox), _) =
                    registrations.remove(&participants[1]).unwrap();
                let to = participants[1].clone();
                context.child("sender").spawn(move |context| async move {
                    for (at, channel, bytes) in sends {
                        context.sleep_until(origin + at).await;
                        let sender = if channel == 0 {
                            &mut votes
                        } else {
                            &mut certificates
                        };
                        let sent = sender.send(Recipients::One(to.clone()), bytes.to_vec(), false);
                        assert_eq!(sent, vec![to.clone()]);
                    }
                });
                let mut arrivals = Vec::new();
                let mut gst_at = gst_at;
                loop {
                    let elapsed = || context.current().duration_since(origin).unwrap();
                    select! {
                        message = vote_inbox.recv() => {
                            arrivals.push((0, message.unwrap().1.as_ref().to_vec(), elapsed()));
                        },
                        message = certificate_inbox.recv() => {
                            arrivals.push((1, message.unwrap().1.as_ref().to_vec(), elapsed()));
                        },
                        _ = context.sleep_until(origin + gst_at.unwrap_or(until)) => {
                            if gst_at.take().is_none() {
                                break;
                            }
                            gst().await;
                            apply_partition(&oracle, &participants, None, &default_link()).await;
                        },
                    }
                }
                (arrivals, log())
            })
        })
    }

    /// The pair from node 0 to node 1 has class 1 and one spell from 1 s to
    /// 1.05 s that adds 2 s. A vote sent before the spell arrives over the class
    /// link; a vote sent in the spell arrives late by the extra latency; a
    /// certificate sent after the spell, over the class link again, arrives
    /// after that vote. The loss-only control swaps the pair's link at the same
    /// times and delivers the same messages in the same order, without the
    /// delay.
    #[test]
    fn a_spell_delays_its_pair_in_order_and_the_control_only_swaps() {
        let ms = Duration::from_millis;
        let mut classes = [[0u8; NODES]; NODES];
        classes[0][1] = 1;
        let spell = Spell {
            sender: 0,
            receiver: 1,
            start: ms(1_000),
            length: ms(50),
            extra: ms(2_000),
        };
        let plan = SlowPlan::new(classes).with_spells(vec![spell]);
        let sends: Vec<(Duration, u64, &'static [u8])> = vec![
            (ms(500), 0, b"vote 1"),
            (ms(1_020), 0, b"vote 2"),
            (ms(1_100), 1, b"certificate 2"),
        ];
        let class = SIMPLEX_CLASSES[1].apply(&default_link());
        let mut swaps = Vec::new();
        for (loss_only, plan) in [(false, plan.clone()), (true, plan.loss_only())] {
            let (arrivals, log) = spell_world(plan, sends.clone(), None, ms(5_000));
            let order: Vec<(u64, &[u8])> = arrivals
                .iter()
                .map(|(channel, bytes, _)| (*channel, bytes.as_slice()))
                .collect();
            assert_eq!(
                order,
                [
                    (0, b"vote 1".as_slice()),
                    (0, b"vote 2".as_slice()),
                    (1, b"certificate 2".as_slice())
                ],
                "loss_only={loss_only} {arrivals:?}"
            );
            assert!(arrivals[0].2 < ms(1_000), "{arrivals:?}");
            if loss_only {
                assert!(arrivals[2].2 < ms(1_500), "{arrivals:?}");
            } else {
                assert!(arrivals[1].2 >= ms(3_000), "{arrivals:?}");
                assert!(arrivals[2].2 >= arrivals[1].2, "{arrivals:?}");
            }
            let entry = if loss_only {
                class.latency
            } else {
                class.latency + spell.extra
            };
            let spelled: Vec<_> = log
                .iter()
                .filter(|call| call.spell.is_some())
                .map(|call| (call.sender, call.receiver, call.latency, call.jitter))
                .collect();
            assert_eq!(
                spelled,
                [
                    (0, 1, entry, class.jitter),
                    (0, 1, class.latency, class.jitter)
                ],
                "loss_only={loss_only}"
            );
            swaps.push(log.iter().filter_map(|call| call.spell).collect::<Vec<_>>());
        }
        assert_eq!(swaps[0], swaps[1]);
        let (start, end) = (swaps[0][0], swaps[0][1]);
        assert!(start >= ms(1_000) && start < ms(1_020), "{swaps:?}");
        assert!(end >= ms(1_050) && end < ms(1_100), "{swaps:?}");
    }

    /// A spell's release under sustained load. Nodes 0, 2 and 3 each send
    /// [`BATCH`] messages to node 1 every [`TICK`], within the quota, until
    /// [`STOP`]. A spell on each of their pairs delays the first batch by
    /// [`EXTRA`], so every later batch waits behind it on the ordered link
    /// and all of them become ready at once when it arrives: more than twice
    /// the receiver's capacity, with more than the capacity sent while that
    /// backlog drains. Node 1 reads through the p2p codec's background
    /// receiver with `Sequential` decode, which drops a decoded message when
    /// its mailbox of the receiver's capacity is full; a consumer task empties
    /// the mailbox each time it runs. With `held`, every receiver is held (a
    /// pair hold that holds nothing), so the backlog goes through the held
    /// receiver's queue instead of the plain receiver's pacing.
    fn spell_release_under_load(held: bool) -> ingress::Drain {
        let ms = Duration::from_millis;
        let spell = |sender| Spell {
            sender,
            receiver: 1,
            start: TICK / 2,
            length: TICK,
            extra: EXTRA,
        };
        let plan = SlowPlan::default().with_spells(vec![spell(0), spell(2), spell(3)]);
        let release = TICK + EXTRA;
        Slowed { inner: (), plan }.run(|()| {
            deterministic::Runner::seeded(1).start(|mut context| async move {
                let mut input = FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
                input.configuration = N4F1C3;
                input.partition = Partition::Connected;
                input.degraded_network = false;
                let pairs = held.then(clog::attach_pairs::<PublicKeyOf<SimplexCertificateMock>>);
                let (oracle, participants, _, mut registrations) =
                    setup_network::<SimplexCertificateMock>(&mut context, &input).await;
                clog::detach_pairs();
                assert_eq!(pairs.is_some(), held);
                spells(&context, &oracle, &participants);
                let origin = context.current();
                let ((_, receiver), _, _) = registrations.remove(&participants[1]).unwrap();
                let capacity = receiver.capacity().get();
                let (ingress, mut mailbox) = WrappedBackgroundReceiver::<_, _, _, _, u64, _>::new(
                    context.child("ingress"),
                    receiver,
                    (),
                    NoopBlocker::default(),
                    Sequential,
                );
                ingress.start();
                let delivered = Arc::new(Mutex::new(Vec::new()));
                let (sink, peers) = (delivered.clone(), participants.clone());
                let _consumer = context.child("consumer").spawn(move |context| async move {
                    while let Some((peer, seq)) = mailbox.recv().await {
                        let from = peers.iter().position(|key| *key == peer).unwrap();
                        sink.lock().push((from, seq, context.current()));
                    }
                });
                let senders = [0, 2, 3];
                let mut channels: Vec<_> = senders
                    .iter()
                    .map(|from| {
                        let ((sender, _), _, _) =
                            registrations.remove(&participants[*from]).unwrap();
                        sender
                    })
                    .collect();
                let to = participants[1].clone();
                let mut next = [0u64; NODES];
                let (mut held, mut last_held, mut sends) = (0, [0u64; NODES], Vec::new());
                for tick in 1..(STOP.as_millis() / TICK.as_millis()) as u32 {
                    let at = TICK * tick;
                    context.sleep_until(origin + at).await;
                    for (from, sender) in senders.iter().zip(channels.iter_mut()) {
                        for _ in 0..BATCH {
                            let message = next[*from].encode().to_vec();
                            let sent = sender.send(Recipients::One(to.clone()), message, false);
                            assert_eq!(sent, vec![to.clone()]);
                            next[*from] += 1;
                        }
                        if at < release {
                            held += BATCH;
                            last_held[*from] = next[*from] - 1;
                        }
                    }
                    sends.push(at);
                }
                let sent = senders.len() * BATCH * sends.len();
                while delivered.lock().len() < sent && context.current() < origin + DEADLINE {
                    context.sleep(ms(1_000)).await;
                }
                let delivered = delivered.lock().clone();
                let drained = delivered
                    .iter()
                    .filter(|(from, seq, _)| *seq <= last_held[*from])
                    .map(|(_, _, at)| at.duration_since(origin).unwrap())
                    .max()
                    .unwrap_or_default();
                let during = sends
                    .iter()
                    .filter(|at| **at >= release && **at <= drained)
                    .count()
                    * senders.len()
                    * BATCH;
                ingress::Drain {
                    capacity,
                    held,
                    during,
                    sent,
                    delivered: delivered
                        .into_iter()
                        .map(|(from, seq, _)| (from, seq))
                        .collect(),
                }
            })
        })
    }

    const BATCH: usize = 100;
    const TICK: Duration = Duration::from_millis(100);
    const EXTRA: Duration = Duration::from_millis(3_500);
    const STOP: Duration = Duration::from_secs(6);
    const DEADLINE: Duration = Duration::from_secs(60);

    /// Healthy side of [`an_unpaced_spell_release_fails_pace`]: each sender's
    /// backlog reaches the mailbox one quota burst at once and the rest paced,
    /// so the pacing check holds.
    #[test]
    fn a_spell_release_keeps_pace() {
        spell_release_under_load(false).check(true);
    }

    /// Planted fault: a receiver that returns what the network has ready with
    /// no pacing overflows the mailbox of [`spell_release_under_load`].
    #[test]
    #[should_panic(expected = "PACE violated")]
    fn an_unpaced_spell_release_fails_pace() {
        clog::unpaced(|| spell_release_under_load(false)).check(true);
    }

    /// [`a_spell_release_keeps_pace`] through held receivers.
    #[test]
    fn a_held_spell_release_keeps_pace() {
        spell_release_under_load(true).check(true);
    }

    /// [`an_unpaced_spell_release_fails_pace`] through held receivers.
    #[test]
    #[should_panic(expected = "PACE violated")]
    fn an_unpaced_held_spell_release_fails_pace() {
        clog::unpaced(|| spell_release_under_load(true)).check(true);
    }

    /// Two spells back to back on a pair: the first one's end swaps the class
    /// link back before the second one's start swaps it out again.
    #[test]
    fn back_to_back_spells_end_before_the_next_starts() {
        let ms = Duration::from_millis;
        let spell = |start, extra| Spell {
            sender: 2,
            receiver: 0,
            start: ms(start),
            length: ms(50),
            extra: ms(extra),
        };
        let plan = SlowPlan::default().with_spells(vec![spell(1_000, 300), spell(1_050, 600)]);
        let (_, log) = spell_world(plan, Vec::new(), None, ms(2_000));
        let latency = default_link().latency;
        let swaps: Vec<_> = log
            .iter()
            .filter(|call| call.spell.is_some())
            .map(|call| (call.sender, call.receiver, call.latency))
            .collect();
        assert_eq!(
            swaps,
            [
                (2, 0, latency + ms(300)),
                (2, 0, latency),
                (2, 0, latency + ms(600)),
                (2, 0, latency),
            ]
        );
    }

    /// [`gst`] in the middle of a spell stops the spells: the spell's link stays
    /// until the heal gives the pair its underlying link, the spell never ends
    /// with its class link, and a later spell never starts.
    #[test]
    fn gst_stops_the_spells_before_the_heal() {
        let ms = Duration::from_millis;
        let mut classes = [[0u8; NODES]; NODES];
        classes[0][1] = 2;
        let spell = |start, length| Spell {
            sender: 0,
            receiver: 1,
            start: ms(start),
            length: ms(length),
            extra: ms(500),
        };
        let plan = SlowPlan::new(classes).with_spells(vec![spell(1_000, 1_000), spell(3_000, 100)]);
        let (arrivals, log) = spell_world(
            plan,
            vec![(ms(2_500), 0, b"vote")],
            Some(ms(1_500)),
            ms(5_000),
        );
        // The pair runs its underlying link after the heal.
        assert_eq!(arrivals.len(), 1, "{arrivals:?}");
        assert!(arrivals[0].2 < ms(2_600), "{arrivals:?}");
        let class = SIMPLEX_CLASSES[2].apply(&default_link());
        let pair: Vec<_> = log
            .iter()
            .filter(|call| (call.sender, call.receiver) == (0, 1))
            .map(|call| (call.latency, call.spell.is_some(), call.after_gst))
            .collect();
        assert_eq!(
            pair,
            [
                (class.latency, false, false),
                (class.latency + ms(500), true, false),
                (default_link().latency, false, true),
            ]
        );
    }
}
