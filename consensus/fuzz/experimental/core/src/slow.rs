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
//! heal restores the links the run had before the classes, per pair. Without an
//! attached plan [`link`] returns the link it is given, so a target that does
//! not use [`Slowed`] runs as before.

use crate::clog::PLAN_TAIL_BYTES;
use arbitrary::{Arbitrary, Unstructured};
use commonware_p2p::simulated::Link;
use commonware_utils::{FuzzRng, Probability};
use rand::RngExt as _;
use std::{cell::RefCell, time::Duration};

/// A plan has a class for each directed pair among this many participants, the
/// committee size of every target that uses it. A pair with a participant past
/// them keeps its underlying link.
pub const NODES: usize = 4;

/// The number of speed classes.
pub const CLASSES: usize = 4;

/// Mixed into every byte of the plan stream, so that the stream differs from
/// the clog plan's, the crash plan's, the GST's and the runtime's streams over
/// the same bytes.
const PLAN_TAG: u8 = 0x3c;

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

/// The slow links of one run: a class for each directed pair among the first
/// [`NODES`] participants.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlowPlan {
    classes: [[u8; NODES]; NODES],
}

impl SlowPlan {
    /// The plan with class `classes[sender][receiver]` on each directed pair.
    ///
    /// # Panics
    ///
    /// Panics if a class is not below [`CLASSES`], or if a pair of a node with
    /// itself has a class other than 0.
    pub fn new(classes: [[u8; NODES]; NODES]) -> Self {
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
        Self { classes }
    }

    /// The plan of the fuzzer's input `data`. Pure: the same bytes give the same
    /// plan.
    ///
    /// The plan is a [`FuzzRng`] stream over the last [`PLAN_TAIL_BYTES`] bytes
    /// of `data`, each XOR a tag; it takes no byte from any decoder. The empty
    /// input has the empty plan. Otherwise each directed pair, sender by sender
    /// and then receiver by receiver, gets a class drawn uniformly from the
    /// [`CLASSES`] classes.
    pub fn draw(data: &[u8]) -> Self {
        if data.is_empty() {
            return Self::default();
        }
        let tail = &data[data.len().saturating_sub(PLAN_TAIL_BYTES)..];
        let mut stream = FuzzRng::new(tail.iter().map(|byte| byte ^ PLAN_TAG).collect());
        let mut classes = [[0u8; NODES]; NODES];
        for (sender, row) in classes.iter_mut().enumerate() {
            for (receiver, class) in row.iter_mut().enumerate() {
                if sender != receiver {
                    *class = stream.random_range(0..CLASSES as u8);
                }
            }
        }
        Self { classes }
    }

    /// The class of the link from `sender` to `receiver`: 0 for a pair with a
    /// participant past the first [`NODES`].
    pub fn class(&self, sender: usize, receiver: usize) -> u8 {
        self.classes
            .get(sender)
            .and_then(|row| row.get(receiver))
            .copied()
            .unwrap_or(0)
    }

    /// Whether the plan slows nothing: every class is 0.
    pub fn is_empty(&self) -> bool {
        self.classes.iter().flatten().all(|class| *class == 0)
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
    /// Runs `f` on the inner input with the plan armed on this thread: the first
    /// [`attach`] that `f` reaches starts it. The plan is disarmed and detached
    /// when `f` returns or unwinds. [`log`] is cleared at the start.
    pub fn run<R>(self, f: impl FnOnce(I) -> R) -> R {
        LOG.with_borrow_mut(Vec::clear);
        let _armed = Armed::new(self.plan);
        f(self.inner)
    }
}

/// One link that [`link`] gave while a plan was attached.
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
}

/// The attached plan of the current run.
struct Active {
    plan: SlowPlan,
    table: &'static ClassTable,
    /// The underlying link of each pair: the last one the harness asked for
    /// before GST.
    underlying: [[Option<Link>; NODES]; NODES],
    after_gst: bool,
}

thread_local! {
    static ARMED: RefCell<Option<SlowPlan>> = const { RefCell::new(None) };
    static ACTIVE: RefCell<Option<Active>> = const { RefCell::new(None) };
    static LOG: RefCell<Vec<LinkCall>> = const { RefCell::new(Vec::new()) };
}

/// Arms a plan for the life of the guard.
struct Armed;

impl Armed {
    fn new(plan: SlowPlan) -> Self {
        ARMED.set(Some(plan));
        ACTIVE.set(None);
        Self
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        ARMED.set(None);
        ACTIVE.set(None);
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
    ACTIVE.set(Some(Active {
        plan,
        table,
        underlying: Default::default(),
        after_gst: false,
    }));
}

/// Whether this run attached a plan that slows a link. Checks that assume no
/// network fault read it. False outside [`Slowed::run`].
pub fn slowed_run() -> bool {
    ACTIVE.with_borrow(Option::is_some)
}

/// The link to install from participant `sender` to participant `receiver` in
/// place of `base`, the link the harness would install without slow links.
///
/// Without an attached plan it is `base`. Before [`gst`] it is `base` slowed by
/// the pair's class, and `base` becomes the pair's underlying link. After
/// [`gst`] it is the pair's underlying link, or `base` for a pair that had none.
pub fn link(sender: usize, receiver: usize, base: &Link) -> Link {
    ACTIVE.with_borrow_mut(|active| {
        let Some(active) = active else {
            return base.clone();
        };
        let underlying =
            (sender < NODES && receiver < NODES).then(|| &mut active.underlying[sender][receiver]);
        let link = match underlying {
            Some(underlying) if active.after_gst => {
                underlying.clone().unwrap_or_else(|| base.clone())
            }
            Some(underlying) => {
                *underlying = Some(base.clone());
                active.table[usize::from(active.plan.class(sender, receiver))].apply(base)
            }
            None => base.clone(),
        };
        LOG.with_borrow_mut(|log| {
            log.push(LinkCall {
                sender,
                receiver,
                latency: link.latency,
                jitter: link.jitter,
                success_rate: link.success_rate,
                after_gst: active.after_gst,
            });
        });
        link
    })
}

/// Ends the slow links of this run at GST. Call it before the heal: the heal's
/// links then pass through [`link`] and restore each pair's underlying link.
/// Without an attached plan it does nothing.
pub fn gst() {
    ACTIVE.with_borrow_mut(|active| {
        if let Some(active) = active {
            active.after_gst = true;
        }
    });
}

/// The links [`link`] gave in the last slowed run on this thread, in order.
/// Cleared when [`Slowed::run`] starts.
pub fn log() -> Vec<LinkCall> {
    LOG.with_borrow(Clone::clone)
}

/// Checks the links of a run of `plan` with the classes of `table`, as [`log`]
/// gives them: before GST the last link of each directed pair among the first
/// [`NODES`] participants is `underlying(sender, receiver)` slowed by the pair's
/// class, and after GST each pair gets `underlying(sender, receiver)` exactly
/// once.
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
    let speed = |link: &Link| (link.latency, link.jitter, link.success_rate);
    let logged = |call: &LinkCall| (call.latency, call.jitter, call.success_rate);
    let mut pairs = 0;
    for sender in 0..NODES {
        for receiver in (0..NODES).filter(|receiver| *receiver != sender) {
            pairs += 1;
            let base = underlying(sender, receiver);
            let class = usize::from(plan.class(sender, receiver));
            let of_pair = log
                .iter()
                .filter(|call| call.sender == sender && call.receiver == receiver);
            let last = of_pair
                .clone()
                .rfind(|call| !call.after_gst)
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
                speed(&base),
                "{sender}->{receiver} after GST"
            );
        }
    }
    assert_eq!(log.iter().filter(|call| call.after_gst).count(), pairs);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FuzzInput, default_link, degraded_link};
    use commonware_utils::probability;

    /// The leader timeout of every target that uses slow links.
    const LEADER_TIMEOUT: Duration = Duration::from_secs(1);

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
            gst();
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
}
