//! Gray failures: one honest validator, the victim, is slow, lossy or held on
//! some of its links while every other link stays loss-free.
//!
//! A [`GrayFailurePlan`] names the run's number of participants, the victim,
//! what happens to its links ([`GrayKind`]), in which [`Direction`], with which
//! of the other participants (`peer_mask`), from when ([`StartTrigger`]) and
//! how ([`Pattern`]). [`GrayFailurePlan::draw_for`] decodes a plan from any
//! byte stream, the empty one included, and every plan degrades at least one
//! directed pair.
//!
//! A gray-failure target takes a [`GrayFailureInput`], which gives two streams
//! over its bytes: the base stream for the protocol knobs, and the gray stream
//! (each byte XOR [`GRAY_TAG`]) for the plan. It runs the harness inside
//! [`run`], which arms the plan on this thread: the deterministic runtime runs
//! every task on the thread that started it. The network builder calls
//! [`attach`] before it registers its receivers. The runner calls
//! [`GrayController::arm`] once its network is up and before its engines start,
//! [`GrayController::after_progress`] once they run, and
//! [`GrayController::heal`] when its first phase ends. Without an armed plan,
//! [`attach`] and [`GrayController::arm`] return at once, with no await point,
//! task, context or draw from the runtime, so every other run is unchanged.
//!
//! The controller changes only directed pairs with the victim at one end.
//! `Slow` and `Lossy` install a slower or lossy link on the pair in the
//! simulated network. `Hold` keeps the link and queues the pair's messages at
//! the receiver ([`clog::attach_pairs`]), with no time limit, and delivers them
//! in arrival order when the pair opens. The victim's engine always runs.
//!
//! [`report`] keeps what the controller did in the last run on this thread, for
//! tests.

use crate::{
    clog, fault_log,
    progress::Watch,
    utils::{MAX_PARTITION_NODES, set_link},
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_p2p::simulated::{Link, Oracle};
use commonware_runtime::{Clock, Handle, Spawner, Supervisor as _, deterministic};
use commonware_utils::{Array, FuzzRng, Probability};
use rand::RngExt as _;
use std::{
    any::Any, cell::RefCell, collections::BTreeSet, fmt, future::Future, ops::RangeInclusive,
    pin::Pin, time::Duration,
};

/// Mixed into every byte of the gray stream, so that it differs from the base
/// stream over the same bytes.
pub const GRAY_TAG: u8 = 0x9d;

/// The participants of a plan from [`GrayFailurePlan::draw`]: four honest
/// validators. [`GrayFailurePlan::draw_for`] takes 2 to
/// [`MAX_PARTITION_NODES`].
pub const NODES: usize = 4;

/// Added latency of a [`GrayKind::Slow`] pair, in milliseconds.
pub const SLOW_LATENCY_MS: RangeInclusive<u16> = 250..=4000;
/// Added jitter of a [`GrayKind::Slow`] pair, in milliseconds.
pub const SLOW_JITTER_MS: RangeInclusive<u16> = 0..=500;
/// Percentage of messages a [`GrayKind::Lossy`] pair drops: at most 95, so the
/// victim stays reachable.
pub const LOSSY_DROP_PCT: RangeInclusive<u8> = 30..=95;
/// Added latency of a [`GrayKind::Lossy`] pair, in milliseconds.
pub const LOSSY_LATENCY_MS: RangeInclusive<u16> = 0..=500;
/// How long a flapping plan degrades its pairs each time, in milliseconds.
pub const FLAP_DEGRADED_MS: RangeInclusive<u16> = 500..=3000;
/// How long a flapping plan opens its pairs each time, in milliseconds.
pub const FLAP_OPEN_MS: RangeInclusive<u16> = 50..=400;
/// The highest progress an [`StartTrigger::AfterProgress`] waits for.
pub const MAX_START_PROGRESS: u64 = 4;

/// The bytes of a gray-failure target's input.
///
/// Its `Arbitrary` implementation takes every remaining byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrayFailureInput {
    bytes: Vec<u8>,
}

impl<'a> Arbitrary<'a> for GrayFailureInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            bytes: u.bytes(u.len())?.to_vec(),
        })
    }

    fn arbitrary_take_rest(mut u: Unstructured<'a>) -> arbitrary::Result<Self> {
        Self::arbitrary(&mut u)
    }
}

impl GrayFailureInput {
    /// The input of `bytes`.
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// The input's bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The base stream: the input's bytes as they are.
    pub fn base(&self) -> FuzzRng {
        FuzzRng::new(self.bytes.clone())
    }

    /// The gray stream: each byte of the input XOR [`GRAY_TAG`].
    pub fn gray(&self) -> FuzzRng {
        FuzzRng::new(self.bytes.iter().map(|byte| byte ^ GRAY_TAG).collect())
    }
}

/// What happens to a degraded pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrayKind {
    /// The receiver queues the pair's messages, drops none, and delivers them in
    /// arrival order when the pair opens.
    Hold,
    /// The pair's link gets `latency_ms` more latency and `jitter_ms` more
    /// jitter, and stays loss-free.
    Slow { latency_ms: u16, jitter_ms: u16 },
    /// The pair's link drops `drop_pct` percent of its messages and gets
    /// `latency_ms` more latency.
    Lossy { drop_pct: u8, latency_ms: u16 },
}

/// Which way the degraded pairs point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// From each chosen peer to the victim.
    Inbound,
    /// From the victim to each chosen peer.
    Outbound,
    /// Both ways.
    Both,
}

/// When the plan first degrades its pairs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartTrigger {
    /// Before the engines start.
    Genesis,
    /// When the first participant reaches the given progress (a finalized view
    /// in Simplex, a delivered height in marshal).
    AfterProgress(u64),
}

/// How the degraded pairs behave until the first phase ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pattern {
    /// Degraded throughout.
    Continuous,
    /// Degraded for `degraded_ms`, then open (the loss-free link, nothing
    /// held) for `open_ms`, over and over.
    Flap { degraded_ms: u16, open_ms: u16 },
}

/// One gray failure of a run of `nodes` participants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrayFailurePlan {
    /// The number of participants, 2 to [`MAX_PARTITION_NODES`].
    pub nodes: usize,
    /// The degraded participant, below `nodes`.
    pub victim: usize,
    /// What happens to its degraded pairs.
    pub kind: GrayKind,
    /// Which way they point.
    pub direction: Direction,
    /// Which of the other participants the victim has degraded pairs with: bit
    /// `i` is the `i`-th of them in index order. 1 to `2^(nodes - 1) - 1`.
    pub peer_mask: u8,
    /// When the pairs are first degraded.
    pub start: StartTrigger,
    /// How they behave until the first phase ends.
    pub pattern: Pattern,
}

impl GrayFailurePlan {
    /// Decodes a plan of [`NODES`] participants ([`Self::draw_for`]).
    pub fn draw(stream: &mut FuzzRng, target: u64) -> Self {
        Self::draw_for(stream, NODES, target)
    }

    /// Decodes a plan of `nodes` participants from `stream` for a run whose
    /// first phase requires the progress `target`. Every field is in its
    /// documented range. An [`StartTrigger::AfterProgress`] waits for 1 to
    /// `min(4, target - 1)`, so the first phase cannot end before it degrades
    /// the pairs; a `target` below 2 gives [`StartTrigger::Genesis`].
    ///
    /// # Panics
    ///
    /// Panics if `nodes` is not from 2 to [`MAX_PARTITION_NODES`].
    pub fn draw_for(stream: &mut FuzzRng, nodes: usize, target: u64) -> Self {
        assert!(
            (2..=MAX_PARTITION_NODES).contains(&nodes),
            "a gray failure has 2 to {MAX_PARTITION_NODES} nodes, not {nodes}"
        );
        let victim = stream.random_range(0..nodes);
        let kind = match stream.random_range(0..3u8) {
            0 => GrayKind::Hold,
            1 => GrayKind::Slow {
                latency_ms: stream.random_range(SLOW_LATENCY_MS),
                jitter_ms: stream.random_range(SLOW_JITTER_MS),
            },
            _ => GrayKind::Lossy {
                drop_pct: stream.random_range(LOSSY_DROP_PCT),
                latency_ms: stream.random_range(LOSSY_LATENCY_MS),
            },
        };
        let direction = match stream.random_range(0..3u8) {
            0 => Direction::Inbound,
            1 => Direction::Outbound,
            _ => Direction::Both,
        };
        let peer_mask = stream.random_range(1..=(1u8 << (nodes - 1)) - 1);
        let latest = MAX_START_PROGRESS.min(target.saturating_sub(1));
        let after = stream.random_range(0..2u8) == 1;
        let start = if after && latest >= 1 {
            StartTrigger::AfterProgress(stream.random_range(1..=latest))
        } else {
            StartTrigger::Genesis
        };
        let pattern = if stream.random_range(0..2u8) == 1 {
            Pattern::Flap {
                degraded_ms: stream.random_range(FLAP_DEGRADED_MS),
                open_ms: stream.random_range(FLAP_OPEN_MS),
            }
        } else {
            Pattern::Continuous
        };
        Self {
            nodes,
            victim,
            kind,
            direction,
            peer_mask,
            start,
            pattern,
        }
    }

    /// The participants other than the victim, in index order.
    pub fn healthy(&self) -> Vec<usize> {
        (0..self.nodes)
            .filter(|node| *node != self.victim)
            .collect()
    }

    /// The participants the victim has degraded pairs with, in index order.
    pub fn peers(&self) -> Vec<usize> {
        self.healthy()
            .into_iter()
            .enumerate()
            .filter(|(bit, _)| self.peer_mask & (1 << bit) != 0)
            .map(|(_, node)| node)
            .collect()
    }

    /// The degraded directed pairs, each a sender and a receiver: the victim is
    /// one of the two.
    pub fn pairs(&self) -> Vec<(usize, usize)> {
        let mut pairs = Vec::new();
        for peer in self.peers() {
            if matches!(self.direction, Direction::Inbound | Direction::Both) {
                pairs.push((peer, self.victim));
            }
            if matches!(self.direction, Direction::Outbound | Direction::Both) {
                pairs.push((self.victim, peer));
            }
        }
        pairs
    }

    /// The link of a degraded pair whose loss-free link is `base`; `None` for
    /// [`GrayKind::Hold`], which keeps the link.
    pub fn link(&self, base: &Link) -> Option<Link> {
        let ms = |ms: u16| Duration::from_millis(u64::from(ms));
        match self.kind {
            GrayKind::Hold => None,
            GrayKind::Slow {
                latency_ms,
                jitter_ms,
            } => Some(Link {
                latency: base.latency + ms(latency_ms),
                jitter: base.jitter + ms(jitter_ms),
                success_rate: base.success_rate,
            }),
            GrayKind::Lossy {
                drop_pct,
                latency_ms,
            } => Some(Link {
                latency: base.latency + ms(latency_ms),
                jitter: base.jitter,
                success_rate: Probability::new(u64::from(100 - drop_pct.min(100)), 100)
                    .expect("a percentage is a probability"),
            }),
        }
    }
}

impl fmt::Display for GrayFailurePlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{{victim={} kind=", self.victim)?;
        match self.kind {
            GrayKind::Hold => write!(f, "hold")?,
            GrayKind::Slow {
                latency_ms,
                jitter_ms,
            } => write!(f, "slow(latency_ms={latency_ms} jitter_ms={jitter_ms})")?,
            GrayKind::Lossy {
                drop_pct,
                latency_ms,
            } => write!(f, "lossy(drop_pct={drop_pct} latency_ms={latency_ms})")?,
        }
        let direction = match self.direction {
            Direction::Inbound => "inbound",
            Direction::Outbound => "outbound",
            Direction::Both => "both",
        };
        write!(f, " direction={direction} peers={:?} start=", self.peers())?;
        match self.start {
            StartTrigger::Genesis => write!(f, "genesis")?,
            StartTrigger::AfterProgress(k) => write!(f, "after_progress({k})")?,
        }
        match self.pattern {
            Pattern::Continuous => write!(f, " pattern=continuous}}"),
            Pattern::Flap {
                degraded_ms,
                open_ms,
            } => write!(
                f,
                " pattern=flap(degraded_ms={degraded_ms} open_ms={open_ms})}}"
            ),
        }
    }
}

/// One change the controller made, at a simulated time since the start of the
/// runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The plan's pairs were degraded.
    Degrade { at: Duration },
    /// A flapping plan opened its pairs.
    Open { at: Duration },
    /// The heal restored every pair of the victim.
    Heal { at: Duration },
}

/// What the controller did in the last run on this thread (see [`report`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The run's plan.
    pub plan: Option<GrayFailurePlan>,
    /// Its changes, in order.
    pub events: Vec<Event>,
    /// Every directed pair, a sender and a receiver, whose link or hold the
    /// controller set.
    pub touched: BTreeSet<(usize, usize)>,
    /// The phases the run passed, each with its name, its watched nodes and
    /// when it passed.
    pub phases: Vec<(&'static str, Vec<Watch>, Duration)>,
}

thread_local! {
    static ARMED: RefCell<Option<GrayFailurePlan>> = const { RefCell::new(None) };
    /// The pair hold of the run, a `clog::PairHold<P>`.
    static HOLD: RefCell<Option<Box<dyn Any>>> = const { RefCell::new(None) };
    static REPORT: RefCell<Report> = RefCell::new(Report::default());
}

/// Arms a plan for the life of the guard.
struct Armed;

impl Armed {
    fn new(plan: GrayFailurePlan) -> Self {
        ARMED.set(Some(plan));
        HOLD.set(None);
        REPORT.set(Report {
            plan: Some(plan),
            ..Report::default()
        });
        Self
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        ARMED.set(None);
        HOLD.set(None);
        clog::detach_pairs();
    }
}

/// Runs `f` with `plan` armed on this thread. The plan is disarmed when `f`
/// returns or unwinds; [`report`] is cleared at the start and kept after.
pub fn run<R>(plan: GrayFailurePlan, f: impl FnOnce() -> R) -> R {
    let _armed = Armed::new(plan);
    f()
}

/// The plan armed on this thread, if any.
pub fn armed() -> Option<GrayFailurePlan> {
    ARMED.with_borrow(|armed| *armed)
}

/// The armed plan as a failure message shows it, if any.
pub fn describe() -> Option<String> {
    armed().map(|plan| plan.to_string())
}

/// What the controller did in the last run on this thread.
pub fn report() -> Report {
    REPORT.with_borrow(Clone::clone)
}

/// Records in [`report`] that the phase `name`, watching `watched`, passed at
/// `at` (a simulated time since the start of the runtime). Does nothing without
/// an armed plan.
pub fn record_phase(name: &'static str, watched: &[Watch], at: Duration) {
    if armed().is_some() {
        REPORT.with_borrow_mut(|report| report.phases.push((name, watched.to_vec(), at)));
    }
}

fn record(event: Event, touched: &[(usize, usize)]) {
    REPORT.with_borrow_mut(|report| {
        report.events.push(event);
        report.touched.extend(touched.iter().copied());
    });
}

/// Prepares the network of a run with an armed [`GrayKind::Hold`] plan: starts
/// the pair hold ([`clog::attach_pairs`]) that the receivers the builder
/// registers next join. Call it once per network, before registration. With no
/// armed plan, or another kind, it does nothing.
pub fn attach<P: Array>() {
    if armed().is_some_and(|plan| plan.kind == GrayKind::Hold) {
        HOLD.set(Some(Box::new(clog::attach_pairs::<P>())));
    }
}

/// The pair hold [`attach`] started in this run, if any.
#[cfg(test)]
pub(crate) fn pair_hold<P: Array>() -> Option<clog::PairHold<P>> {
    HOLD.with_borrow(|hold| {
        hold.as_ref()
            .and_then(|hold| hold.downcast_ref::<clog::PairHold<P>>())
            .cloned()
    })
}

/// The links and the hold the controller changes.
struct Links<P: Array> {
    plan: GrayFailurePlan,
    oracle: Oracle<P, deterministic::Context>,
    participants: Vec<P>,
    base: Link,
    hold: Option<clog::PairHold<P>>,
}

impl<P: Array> Clone for Links<P> {
    fn clone(&self) -> Self {
        Self {
            plan: self.plan,
            oracle: self.oracle.clone(),
            participants: self.participants.clone(),
            base: self.base.clone(),
            hold: self.hold.clone(),
        }
    }
}

impl<P: Array> Links<P> {
    async fn set(&self, pairs: &[(usize, usize)], link: &Link) {
        for &(sender, receiver) in pairs {
            let (sender, receiver) = (
                self.participants[sender].clone(),
                self.participants[receiver].clone(),
            );
            set_link(&self.oracle, sender, receiver, link.clone())
                .await
                .expect("the link is set");
        }
    }

    /// Degrades the plan's pairs.
    async fn degrade(&self, context: &deterministic::Context) {
        let pairs = self.plan.pairs();
        match (&self.hold, self.plan.link(&self.base)) {
            (Some(hold), _) => hold.hold_only(pairs.iter().map(|&(sender, receiver)| {
                (
                    self.participants[sender].clone(),
                    self.participants[receiver].clone(),
                )
            })),
            (None, Some(link)) => self.set(&pairs, &link).await,
            (None, None) => unreachable!("a held plan has a pair hold"),
        }
        record(
            Event::Degrade {
                at: fault_log::now(context),
            },
            &pairs,
        );
    }

    /// Opens the plan's pairs.
    async fn open(&self, context: &deterministic::Context) {
        let pairs = self.plan.pairs();
        match &self.hold {
            Some(hold) => hold.release(),
            None => self.set(&pairs, &self.base).await,
        }
        record(
            Event::Open {
                at: fault_log::now(context),
            },
            &pairs,
        );
    }

    /// Installs the loss-free link on every directed pair of the victim and
    /// releases every held pair.
    async fn restore(&self, context: &deterministic::Context) {
        let victim = self.plan.victim;
        let pairs: Vec<_> = self
            .plan
            .healthy()
            .into_iter()
            .flat_map(|peer| [(peer, victim), (victim, peer)])
            .collect();
        if let Some(hold) = &self.hold {
            hold.release();
        }
        self.set(&pairs, &self.base).await;
        record(
            Event::Heal {
                at: fault_log::now(context),
            },
            &pairs,
        );
    }
}

/// A future that ends when a run reaches some progress.
pub type Reached = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Applies the armed plan of a run to its network (see the module docs).
pub struct GrayController<P: Array> {
    links: Links<P>,
    task: Option<Handle<()>>,
}

impl<P: Array> GrayController<P> {
    /// Starts the armed plan on the network of `oracle`, whose participants are
    /// `participants` in index order and whose loss-free link is `base`. Call
    /// it once the network is up and before the engines start. A
    /// [`StartTrigger::Genesis`] plan degrades its pairs now; a flapping one
    /// then starts its task (`gray_failure`).
    ///
    /// With no armed plan it returns `None` at once, with no await point.
    ///
    /// # Panics
    ///
    /// Panics unless there are as many participants as the plan has, or if a
    /// [`GrayKind::Hold`] plan has no pair hold ([`attach`]).
    pub async fn arm(
        context: &deterministic::Context,
        oracle: &Oracle<P, deterministic::Context>,
        participants: &[P],
        base: &Link,
    ) -> Option<Self> {
        let plan = armed()?;
        assert_eq!(
            participants.len(),
            plan.nodes,
            "a gray failure has the plan's nodes"
        );
        let hold = (plan.kind == GrayKind::Hold).then(|| {
            HOLD.with_borrow(|hold| {
                hold.as_ref()
                    .and_then(|hold| hold.downcast_ref::<clog::PairHold<P>>())
                    .cloned()
                    .expect("the network builder attached the pair hold")
            })
        });
        let mut controller = Self {
            links: Links {
                plan,
                oracle: oracle.clone(),
                participants: participants.to_vec(),
                base: base.clone(),
                hold,
            },
            task: None,
        };
        if plan.start == StartTrigger::Genesis {
            controller.links.degrade(context).await;
            controller.spawn(context, None);
        }
        Some(controller)
    }

    /// The plan.
    pub const fn plan(&self) -> &GrayFailurePlan {
        &self.links.plan
    }

    /// For a [`StartTrigger::AfterProgress`] plan, starts the task
    /// (`gray_failure`) that degrades the plan's pairs when `reached` ends,
    /// then flaps them if the plan flaps. `reached` is the runner's future
    /// that ends when the first participant reaches the plan's progress. Call
    /// it once the engines run. A [`StartTrigger::Genesis`] plan drops
    /// `reached`.
    pub fn after_progress(&mut self, context: &deterministic::Context, reached: Reached) {
        if matches!(self.links.plan.start, StartTrigger::AfterProgress(_)) {
            self.spawn(context, Some(reached));
        }
    }

    fn spawn(&mut self, context: &deterministic::Context, reached: Option<Reached>) {
        let pattern = self.links.plan.pattern;
        if reached.is_none() && pattern == Pattern::Continuous {
            return;
        }
        let links = self.links.clone();
        let ms = |ms: u16| Duration::from_millis(u64::from(ms));
        self.task = Some(
            context
                .child("gray_failure")
                .spawn(move |context| async move {
                    if let Some(reached) = reached {
                        reached.await;
                        links.degrade(&context).await;
                    }
                    if let Pattern::Flap {
                        degraded_ms,
                        open_ms,
                    } = pattern
                    {
                        loop {
                            context.sleep(ms(degraded_ms)).await;
                            links.open(&context).await;
                            context.sleep(ms(open_ms)).await;
                            links.degrade(&context).await;
                        }
                    }
                }),
        );
    }

    /// Ends the gray failure: stops the controller's task and waits for it,
    /// installs the loss-free link on every directed pair of the victim, and
    /// releases every held pair, whose receivers then deliver what they queued
    /// in arrival order.
    pub async fn heal(&mut self, context: &deterministic::Context) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
        self.links.restore(context).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FuzzInput, N4F0C4, default_link, setup_network, simplex::SimplexCertificateMock,
        utils::Partition,
    };
    use commonware_p2p::{Receiver as _, Recipients, Sender as _};
    use commonware_runtime::Runner as _;
    use commonware_utils::probability;
    use std::collections::BTreeMap;

    fn plans(target: u64) -> Vec<GrayFailurePlan> {
        (0u16..4000)
            .map(|seed| {
                GrayFailurePlan::draw(&mut FuzzRng::new(seed.to_le_bytes().to_vec()), target)
            })
            .collect()
    }

    #[test]
    fn every_plan_is_legal() {
        for target in [0, 1, 2, 3, 12] {
            for plan in plans(target) {
                assert!(plan.victim < NODES);
                assert!((1..=7).contains(&plan.peer_mask));
                match plan.kind {
                    GrayKind::Hold => {}
                    GrayKind::Slow {
                        latency_ms,
                        jitter_ms,
                    } => {
                        assert!(SLOW_LATENCY_MS.contains(&latency_ms));
                        assert!(SLOW_JITTER_MS.contains(&jitter_ms));
                    }
                    GrayKind::Lossy {
                        drop_pct,
                        latency_ms,
                    } => {
                        assert!(LOSSY_DROP_PCT.contains(&drop_pct));
                        assert!(LOSSY_LATENCY_MS.contains(&latency_ms));
                    }
                }
                if let StartTrigger::AfterProgress(k) = plan.start {
                    assert!(k >= 1 && k <= MAX_START_PROGRESS.min(target - 1), "{plan}");
                }
                if let Pattern::Flap {
                    degraded_ms,
                    open_ms,
                } = plan.pattern
                {
                    assert!(FLAP_DEGRADED_MS.contains(&degraded_ms));
                    assert!(FLAP_OPEN_MS.contains(&open_ms));
                }
                let pairs = plan.pairs();
                assert!(!pairs.is_empty(), "{plan}");
                assert!(
                    pairs
                        .iter()
                        .all(|(sender, receiver)| (*sender == plan.victim)
                            != (*receiver == plan.victim)),
                    "{plan}"
                );
            }
        }
    }

    /// A plan of four participants decodes as [`GrayFailurePlan::draw`] does.
    #[test]
    fn a_four_node_draw_is_the_default_draw() {
        for seed in 0u16..512 {
            let stream = || FuzzRng::new(seed.to_le_bytes().to_vec());
            assert_eq!(
                GrayFailurePlan::draw_for(&mut stream(), NODES, 12),
                GrayFailurePlan::draw(&mut stream(), 12)
            );
        }
        assert_eq!(
            GrayFailurePlan::draw_for(&mut FuzzRng::new(Vec::new()), NODES, 12),
            GrayFailurePlan::draw(&mut FuzzRng::new(Vec::new()), 12)
        );
    }

    /// A plan of each size picks any participant as the victim and any
    /// non-empty set of the others as its peers.
    #[test]
    fn draws_cover_the_victims_and_peers_of_every_size() {
        for nodes in 2..=MAX_PARTITION_NODES {
            let plans: Vec<_> = (0u16..4000)
                .map(|seed| {
                    GrayFailurePlan::draw_for(
                        &mut FuzzRng::new(seed.to_le_bytes().to_vec()),
                        nodes,
                        12,
                    )
                })
                .collect();
            let victims: BTreeSet<usize> = plans.iter().map(|plan| plan.victim).collect();
            assert_eq!(victims, (0..nodes).collect(), "{nodes} nodes");
            let masks: BTreeSet<u8> = plans.iter().map(|plan| plan.peer_mask).collect();
            assert_eq!(
                masks,
                (1..=(1u8 << (nodes - 1)) - 1).collect(),
                "{nodes} nodes"
            );
            for plan in &plans {
                assert_eq!(plan.nodes, nodes);
                assert_eq!(plan.healthy().len(), nodes - 1);
                assert!(
                    plan.pairs().iter().all(|(sender, receiver)| *sender < nodes
                        && *receiver < nodes
                        && (*sender == plan.victim) != (*receiver == plan.victim)),
                    "{plan}"
                );
            }
        }
    }

    #[test]
    fn draws_refuse_a_size_out_of_range() {
        for nodes in [1, MAX_PARTITION_NODES + 1] {
            let drawn = std::panic::catch_unwind(|| {
                GrayFailurePlan::draw_for(&mut FuzzRng::new(vec![1]), nodes, 12)
            });
            assert!(drawn.is_err(), "{nodes} nodes");
        }
    }

    #[test]
    fn draws_reach_every_value_of_every_dimension() {
        let plans = plans(12);
        let count = |f: &dyn Fn(&GrayFailurePlan) -> String| {
            plans.iter().map(f).collect::<BTreeSet<_>>().len()
        };
        assert_eq!(count(&|plan| plan.victim.to_string()), NODES);
        assert_eq!(
            count(&|plan| format!("{:?}", std::mem::discriminant(&plan.kind))),
            3
        );
        assert_eq!(count(&|plan| format!("{:?}", plan.direction)), 3);
        assert_eq!(count(&|plan| plan.peer_mask.to_string()), 7);
        assert_eq!(count(&|plan| format!("{:?}", plan.start)), 5);
        assert_eq!(
            count(&|plan| format!("{:?}", std::mem::discriminant(&plan.pattern))),
            2
        );
        // A target of 2 leaves one progress to wait for.
        assert!(super::tests::plans(2).iter().all(|plan| matches!(
            plan.start,
            StartTrigger::Genesis | StartTrigger::AfterProgress(1)
        )));
    }

    /// A run that unwinds disarms its plan and ends its pair hold, so the next
    /// run on the thread starts clean.
    #[test]
    fn an_unwinding_run_disarms_its_plan_and_pair_hold() {
        let plan = plans(2)
            .into_iter()
            .find(|plan| plan.kind == GrayKind::Hold)
            .expect("a hold plan");
        let result = std::panic::catch_unwind(|| {
            run(plan, || {
                attach::<commonware_cryptography::ed25519::PublicKey>();
                assert_eq!(armed(), Some(plan));
                assert!(HOLD.with_borrow(Option::is_some));
                assert!(clog::pair_hold_attached());
                panic!("the run unwinds");
            })
        });
        assert!(result.is_err());
        assert_eq!(armed(), None);
        assert!(HOLD.with_borrow(Option::is_none));
        assert!(!clog::pair_hold_attached());
    }

    #[test]
    fn the_empty_input_degrades_the_victim() {
        let input = GrayFailureInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
        assert!(input.bytes().is_empty());
        let plan = GrayFailurePlan::draw(&mut input.gray(), 2);
        assert!(!plan.pairs().is_empty());
        assert_eq!(plan, GrayFailurePlan::draw(&mut input.gray(), 2));
    }

    #[test]
    fn the_two_streams_differ() {
        let input = GrayFailureInput::new(vec![1, 2, 3, 4, 5, 6, 7, 8]);
        let mut base = input.base();
        let mut gray = input.gray();
        let base: Vec<u64> = (0..4).map(|_| base.random_range(0..u64::MAX)).collect();
        let gray: Vec<u64> = (0..4).map(|_| gray.random_range(0..u64::MAX)).collect();
        assert_ne!(base, gray);
    }

    #[test]
    fn pairs_follow_the_direction_and_the_mask() {
        let plan = GrayFailurePlan {
            nodes: NODES,
            victim: 1,
            kind: GrayKind::Hold,
            direction: Direction::Inbound,
            peer_mask: 0b101,
            start: StartTrigger::Genesis,
            pattern: Pattern::Continuous,
        };
        assert_eq!(plan.healthy(), [0, 2, 3]);
        assert_eq!(plan.peers(), [0, 3]);
        assert_eq!(plan.pairs(), [(0, 1), (3, 1)]);
        let outbound = GrayFailurePlan {
            direction: Direction::Outbound,
            ..plan
        };
        assert_eq!(outbound.pairs(), [(1, 0), (1, 3)]);
        let both = GrayFailurePlan {
            direction: Direction::Both,
            peer_mask: 7,
            ..plan
        };
        assert_eq!(both.pairs().len(), 6);
    }

    #[test]
    fn links_add_to_the_loss_free_link() {
        let base = default_link();
        let ms = Duration::from_millis;
        let mut plan = GrayFailurePlan {
            nodes: NODES,
            victim: 0,
            kind: GrayKind::Slow {
                latency_ms: 300,
                jitter_ms: 20,
            },
            direction: Direction::Both,
            peer_mask: 7,
            start: StartTrigger::Genesis,
            pattern: Pattern::Continuous,
        };
        let slow = plan.link(&base).unwrap();
        assert_eq!(
            (slow.latency, slow.jitter, slow.success_rate),
            (ms(310), ms(21), probability!(1.0))
        );
        plan.kind = GrayKind::Lossy {
            drop_pct: 75,
            latency_ms: 0,
        };
        let lossy = plan.link(&base).unwrap();
        assert_eq!(
            (lossy.latency, lossy.success_rate),
            (ms(10), Probability::new(1, 4).unwrap())
        );
        plan.kind = GrayKind::Hold;
        assert!(plan.link(&base).is_none());
    }

    #[test]
    fn plans_print_every_field() {
        let plan = GrayFailurePlan {
            nodes: NODES,
            victim: 2,
            kind: GrayKind::Lossy {
                drop_pct: 40,
                latency_ms: 7,
            },
            direction: Direction::Outbound,
            peer_mask: 0b011,
            start: StartTrigger::AfterProgress(3),
            pattern: Pattern::Flap {
                degraded_ms: 900,
                open_ms: 60,
            },
        };
        assert_eq!(
            plan.to_string(),
            "{victim=2 kind=lossy(drop_pct=40 latency_ms=7) direction=outbound peers=[0, 1] start=after_progress(3) pattern=flap(degraded_ms=900 open_ms=60)}"
        );
    }

    /// What node `to` received from each origin, in order, in a network of
    /// four with `plan` armed: node 0 and node 2 each send `sends` messages to
    /// node 1, one every 100 ms; the controller heals at `heal_at`. Returns the
    /// arrivals as (origin index, payload byte, time in ms) and the report.
    fn hold_world(
        plan: GrayFailurePlan,
        sends: u8,
        heal_at: Duration,
    ) -> (Vec<(usize, u8, u64)>, Report) {
        let arrivals = run(plan, || {
            deterministic::Runner::seeded(1).start(|mut context| async move {
                let mut input = FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
                input.configuration = N4F0C4;
                input.partition = Partition::Connected;
                input.degraded_network = false;
                let (oracle, participants, _, mut registrations) =
                    setup_network::<SimplexCertificateMock>(&mut context, &input).await;
                let mut controller =
                    GrayController::arm(&context, &oracle, &participants, &default_link())
                        .await
                        .expect("armed");
                let index: BTreeMap<_, _> = participants
                    .iter()
                    .enumerate()
                    .map(|(index, key)| (key.clone(), index))
                    .collect();
                let to = participants[1].clone();
                let origin = context.current();
                for from in [0, 2] {
                    let ((mut sender, _), _, _) =
                        registrations.remove(&participants[from]).unwrap();
                    let to = to.clone();
                    context.child("sender").spawn(move |context| async move {
                        for byte in 0..sends {
                            context.sleep(Duration::from_millis(100)).await;
                            sender.send(Recipients::One(to.clone()), vec![byte], false);
                        }
                    });
                }
                let ((_, mut inbox), _, _) = registrations.remove(&to).unwrap();
                let received = context.child("receiver").spawn(move |context| async move {
                    let mut arrivals = Vec::new();
                    for _ in 0..2 * sends {
                        let (from, payload) = inbox.recv().await.unwrap();
                        let at = context.current().duration_since(origin).unwrap();
                        arrivals.push((index[&from], payload.as_ref()[0], at.as_millis() as u64));
                    }
                    arrivals
                });
                context.sleep(heal_at).await;
                controller.heal(&context).await;
                received.await.unwrap()
            })
        });
        (arrivals, report())
    }

    #[test]
    fn a_held_pair_queues_in_order_until_the_heal() {
        let plan = GrayFailurePlan {
            nodes: NODES,
            victim: 1,
            kind: GrayKind::Hold,
            direction: Direction::Inbound,
            peer_mask: 0b001,
            start: StartTrigger::Genesis,
            pattern: Pattern::Continuous,
        };
        let (arrivals, report) = hold_world(plan, 5, Duration::from_secs(60));
        let from = |origin| -> Vec<_> {
            arrivals
                .iter()
                .filter(|(from, _, _)| *from == origin)
                .copied()
                .collect()
        };
        // Node 2 is healthy: its messages arrive within a link delay.
        assert!(from(2).iter().all(|(_, _, at)| *at < 1_000), "{arrivals:?}");
        // Node 0's are held until the heal, then delivered in order.
        let held = from(0);
        assert_eq!(
            held.iter().map(|(_, byte, _)| *byte).collect::<Vec<_>>(),
            [0, 1, 2, 3, 4]
        );
        assert!(held.iter().all(|(_, _, at)| *at >= 60_000), "{arrivals:?}");
        assert_eq!(clog::held_messages(), 5);
        assert!(matches!(
            report.events.as_slice(),
            [Event::Degrade { .. }, Event::Heal { .. }]
        ));
        assert!(
            report
                .touched
                .iter()
                .all(|(sender, receiver)| *sender == 1 || *receiver == 1)
        );
    }

    #[test]
    fn a_flapping_hold_delivers_while_open() {
        let plan = GrayFailurePlan {
            nodes: NODES,
            victim: 1,
            kind: GrayKind::Hold,
            direction: Direction::Inbound,
            peer_mask: 0b001,
            start: StartTrigger::Genesis,
            pattern: Pattern::Flap {
                degraded_ms: 500,
                open_ms: 50,
            },
        };
        let (arrivals, report) = hold_world(plan, 20, Duration::from_secs(60));
        // Every message of node 0 arrives before the heal, in order.
        let held: Vec<_> = arrivals.iter().filter(|(from, _, _)| *from == 0).collect();
        assert_eq!(
            held.iter().map(|(_, byte, _)| *byte).collect::<Vec<_>>(),
            (0..20).collect::<Vec<_>>()
        );
        assert!(held.iter().all(|(_, _, at)| *at < 60_000), "{arrivals:?}");
        assert!(
            report
                .events
                .iter()
                .any(|event| matches!(event, Event::Open { .. }))
        );
    }

    #[test]
    fn a_slow_pair_delays_only_its_messages() {
        let plan = GrayFailurePlan {
            nodes: NODES,
            victim: 1,
            kind: GrayKind::Slow {
                latency_ms: 2000,
                jitter_ms: 0,
            },
            direction: Direction::Inbound,
            peer_mask: 0b001,
            start: StartTrigger::Genesis,
            pattern: Pattern::Continuous,
        };
        let (arrivals, report) = hold_world(plan, 3, Duration::from_secs(60));
        for (from, byte, at) in arrivals {
            let sent = 100 * (u64::from(byte) + 1);
            if from == 0 {
                assert!(at >= sent + 2_000, "{from} {byte} {at}");
            } else {
                assert!(at < sent + 1_000, "{from} {byte} {at}");
            }
        }
        assert_eq!(
            report.touched,
            BTreeSet::from([(0, 1), (1, 0), (1, 2), (1, 3), (2, 1), (3, 1)])
        );
    }

    #[test]
    fn an_unarmed_run_has_no_controller() {
        deterministic::Runner::seeded(1).start(|mut context| async move {
            let mut input = FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
            input.configuration = N4F0C4;
            let (oracle, participants, _, _) =
                setup_network::<SimplexCertificateMock>(&mut context, &input).await;
            assert!(
                GrayController::arm(&context, &oracle, &participants, &default_link())
                    .await
                    .is_none()
            );
        });
        assert!(describe().is_none());
    }
}
