//! Clogs: a node of the simulated network holds its messages for a while and
//! then delivers them in arrival order.
//!
//! A clog holds messages in this layer, at the receivers; the simulated network
//! itself is never changed, so its links, delays and losses stay as in a run
//! without clogs. Each receiver that a network builder registers after
//! [`attach`] goes through [`wrap`]. A wrapped receiver of node `me` holds a
//! message while a clog holds the sending side of its origin, or the receiving
//! side of `me`. It keeps what it holds in its own queue and delivers it, in
//! arrival order, once nothing holds it any longer. A held message has already
//! crossed its link, so it arrives at the release with no new link delay.
//! Without an armed clog a wrapped receiver only forwards.
//!
//! A release is paced by the runtime's clock: the receiver returns at most four
//! queued messages at one instant (fewer at a small capacity), within its
//! receiver-wide allowance, and sleeps on the clock until the next has room, so
//! the consumer's tasks run between instants, as between network deliveries. At
//! the runtime's default cycle of 1 ms the queue leaves at 4,000 messages per
//! second, faster than the quota lets two origins send. While its queue drains,
//! it moves every message the network has ready into the queue first, and each
//! message that arrives while it waits for room, each held or not by the hold
//! at that time, so what arrives during a drain leaves through the same paced
//! path, in arrival order. The simulated network's
//! receiver has no bound: it reports a capacity but queues every message, so a
//! receiver that stopped reading during a drain and then returned the pile in
//! one poll would overflow any bounded mailbox behind it. A receiver with an
//! empty queue returns each message as it arrives, with no wait.
//!
//! A run that draws unclog bursts ([`with_burst_release`]) releases unpaced on
//! purpose. Only the Simplex runners take them: their engines read every
//! network channel in the task that handles each message, so a burst reaches
//! their actors' own mailboxes and no wrapper drops it.
//!
//! A plain receiver, and a held one with an empty queue, also pace each origin
//! as one quota-bound connection does, by the runtime's clock: a burst of its
//! share of the receiver's capacity, then the quota's rate (see [`Receiver`]).
//! A held receiver queues a message without room instead, and its queue leaves
//! at the receiver-wide pace of a release, not at the quota's rate. The
//! simulated network applies a quota only on send and delivers each link in
//! order, so a link whose latency drops, as at the end of a slow spell
//! ([`crate::slow`]), makes every message queued behind its delayed head ready
//! at once: many bursts of one quota-bound sender, which one steady connection
//! of the authenticated network, throttled to a burst and then the quota's
//! rate, never delivers at once. The pacing removes that pile; it models one
//! such connection per origin, not a bound per identity across several
//! connections.
//!
//! A fuzz target opts in by wrapping its input in [`Clogged`] and calling
//! [`Clogged::run`]. The plan reaches the network builders through a
//! thread-local: the deterministic runtime executes every task inline on the
//! thread that started it. Each builder calls [`attach`] once; it does nothing
//! unless the run is wrapped and its plan has a clog. A target that checks
//! liveness calls [`release_all`] at its heal point, or [`settle`] where its
//! liveness wait starts with no heal point before it.
//!
//! A runner whose network faults start after a lead-in splits [`attach`] in
//! two: [`prepare`] creates the hold before the receivers are registered, and
//! [`start`] fits the plan into the fault phase ([`ClogPlan::fit`]) and starts
//! the clogger at its onset. Its heal at GST calls [`release_all`].
//!
//! A pair hold ([`attach_pairs`]) uses the same receivers without a plan or a
//! clogger: its owner holds and releases single directed pairs, an origin at
//! one receiver, for as long as it wants ([`crate::gray_failure`],
//! [`crate::rollback`]). A run has one hold: a pair hold attached after
//! [`attach`] or [`prepare`] joins the clog's hold, and every pair hold of the
//! run shares it. The hold counts the pair holds that hold each pair and
//! delivers a pair's messages only once none of them holds it.
//! [`release_all`] lifts the clogs and every pair.
//!
//! A run inside [`gated`] holds nothing before its first progress: its clogger
//! waits until the runner calls [`progressed`], or until the fallback of
//! [`gated`] passes, and only then applies the clogs active at that time. Each
//! clog keeps its drawn end, so a clog drawn to end before the gate opens never
//! holds anything, and no clog holds anything later than it would ungated.

use crate::{FAULT_PHASE, FUZZ_LOG_ENV};
use arbitrary::{Arbitrary, Unstructured};
use commonware_macros::select;
use commonware_p2p::{
    Message,
    simulated::{self, Error, SplitRouter, SplitTarget},
};
use commonware_runtime::{Clock, Handle, IoBuf, Spawner, Supervisor, deterministic};
use commonware_utils::{
    Array, FuzzRng,
    channel::{fallible::OneshotExt as _, mpsc, oneshot},
    sync::Mutex,
};
use futures::{
    FutureExt as _,
    future::{self, BoxFuture},
};
use rand::RngExt as _;
use std::{
    any::Any,
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    num::NonZeroUsize,
    pin::pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
    task::{self, Poll, Waker},
    time::{Duration, SystemTime},
};

/// Every clog ends by this time after [`attach`].
pub const CLOG_WINDOW: Duration = FAULT_PHASE;

/// A plan holds at most this many clogs.
pub const MAX_CLOGS: usize = 3;

/// Clog starts and lengths are multiples of this step.
pub const CLOG_STEP: Duration = Duration::from_millis(100);

/// The longest clog.
pub const MAX_CLOG_LENGTH: Duration = Duration::from_secs(10);

/// The longest a run of a gated compound target ([`gated`]) waits for its first
/// progress before its clogs start: a run whose first finalization takes
/// longer, such as one cut without a quorum on either side, gets its clogs
/// from then on.
pub const ONSET_FALLBACK: Duration = Duration::from_secs(1);

/// [`ClogPlan::draw`] and [`ClogPlan::draw_some`] read at most this many bytes,
/// from the end of the input.
pub const PLAN_TAIL_BYTES: usize = 16;

/// Mixed into every byte of the plan stream, so that the stream differs from
/// other streams drawn over the same bytes.
pub const PLAN_TAG: u8 = 0x9e;

/// The direction a clog holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// What the node sends is held, at every wrapped receiver.
    Send,
    /// What the node receives is held, at each of its wrapped receivers.
    Receive,
    /// Both directions are held.
    Both,
}

impl Dir {
    const fn send(self) -> bool {
        matches!(self, Self::Send | Self::Both)
    }

    const fn receive(self) -> bool {
        matches!(self, Self::Receive | Self::Both)
    }
}

/// One clog: node `node` (modulo the number of participants at [`attach`])
/// holds `dir` from `start` after [`attach`] for `length`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clog {
    /// The clogged node, taken modulo the number of participants.
    pub node: u8,
    /// The held direction.
    pub dir: Dir,
    /// When the clog starts, counted from [`attach`].
    pub start: Duration,
    /// How long the clog lasts.
    pub length: Duration,
}

impl Clog {
    const fn end(&self) -> Duration {
        self.start.saturating_add(self.length)
    }
}

/// The clogs of one run: zero to [`MAX_CLOGS`], each with a positive length,
/// each ending by the plan's window, [`CLOG_WINDOW`] until [`ClogPlan::fit`]
/// shortens it. Clogs may overlap, also on one node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClogPlan {
    clogs: Vec<Clog>,
    window: Duration,
}

impl Default for ClogPlan {
    fn default() -> Self {
        Self {
            clogs: Vec::new(),
            window: CLOG_WINDOW,
        }
    }
}

impl ClogPlan {
    /// The plan of `clogs`, in the window [`CLOG_WINDOW`].
    ///
    /// # Panics
    ///
    /// Panics if there are more than [`MAX_CLOGS`] clogs, or if a clog has a
    /// zero length or ends after [`CLOG_WINDOW`].
    pub fn new(clogs: Vec<Clog>) -> Self {
        assert!(clogs.len() <= MAX_CLOGS, "at most {MAX_CLOGS} clogs");
        for clog in &clogs {
            assert!(!clog.length.is_zero(), "a clog lasts: {clog:?}");
            assert!(
                clog.end() <= CLOG_WINDOW,
                "a clog ends in the window: {clog:?}"
            );
        }
        Self {
            clogs,
            window: CLOG_WINDOW,
        }
    }

    /// Fits the clogs into `window`, a heal before the plan's window ends:
    /// each clog's start and length are scaled by `window` over the plan's
    /// window, a length to at least 1 ms (at most `window`) and a start to end
    /// by `window`, so the clogs keep their nodes, directions and order and end
    /// by `window` instead of being released before most of them start. The
    /// plan's window becomes `window`. A `window` no shorter than the plan's
    /// leaves the plan as it is, so fitting twice into one window scales once;
    /// an empty `window` removes the clogs.
    pub fn fit(&mut self, window: Duration) {
        if window >= self.window {
            return;
        }
        let from = self.window;
        self.window = window;
        if window.is_zero() {
            self.clogs.clear();
            return;
        }
        let scale = |span: Duration| {
            let nanos = span.as_nanos() * window.as_nanos() / from.as_nanos();
            Duration::from_nanos(u64::try_from(nanos).expect("below the plan's window"))
        };
        for clog in &mut self.clogs {
            let length = scale(clog.length).max(Duration::from_millis(1)).min(window);
            clog.start = scale(clog.start).min(window - length);
            clog.length = length;
        }
    }

    /// Keeps only the clogs for which `keep` is true, in order.
    pub fn retain(&mut self, keep: impl FnMut(&Clog) -> bool) {
        self.clogs.retain(keep);
    }

    /// The time by which every clog ends, counted from the clogger's start.
    pub const fn window(&self) -> Duration {
        self.window
    }

    /// The plan of the fuzzer's input `data`. Pure: the same bytes give the same
    /// plan.
    ///
    /// The plan is a [`FuzzRng`] stream over the last [`PLAN_TAIL_BYTES`] bytes
    /// of `data`, each XOR a tag; it takes no byte from any decoder. The empty
    /// input has the empty plan, so the empty-corpus baseline runs without
    /// clogs. Of the other inputs, half have the empty plan, a quarter a plain
    /// plan and a quarter a swizzle.
    ///
    /// A plain plan holds 1 to [`MAX_CLOGS`] independent clogs, each with a
    /// uniform node byte, a direction with chance 1/3 each, a length of 1 to
    /// `MAX_CLOG_LENGTH / CLOG_STEP` steps and a start step chosen uniformly so
    /// that the clog ends by [`CLOG_WINDOW`].
    ///
    /// A swizzle clogs `k` nodes, 2 to [`MAX_CLOGS`], one after another, holds
    /// them all together, then releases them one after another in an order
    /// drawn uniformly from all `k!` orders (the reverse and the same order
    /// among them). Its node bytes are `b, b + 1, ...`, with no wrap past
    /// `u8::MAX`, so they are distinct modulo any number of participants of at
    /// least `k`. All its clogs hold one direction, drawn as above. Clog `i`,
    /// in node order, starts `i` steps of `g` after the first; the release of
    /// rank `r` comes `r` steps of `g` after the shortest hold of `h`. So
    /// every clog lasts at least `h` and at most `2 (k - 1) g + h`, which is at
    /// most [`MAX_CLOG_LENGTH`], and the swizzle ends by [`CLOG_WINDOW`]. The
    /// clogs are listed in node order.
    pub fn draw(data: &[u8]) -> Self {
        if data.is_empty() {
            return Self::default();
        }
        let tail = &data[data.len().saturating_sub(PLAN_TAIL_BYTES)..];
        let mut stream = FuzzRng::new(tail.iter().map(|byte| byte ^ PLAN_TAG).collect());
        if stream.random_bool(0.5) {
            return Self::default();
        }
        Self::drawn(&mut stream)
    }

    /// The plan of [`Self::draw`] without its first draw, the one that gives half
    /// the inputs the empty plan: a plain plan or a swizzle, drawn from the same
    /// kind of stream, for every non-empty `data`. The empty `data` has the
    /// empty plan. Pure: the same bytes give the same plan.
    pub fn draw_some(data: &[u8]) -> Self {
        if data.is_empty() {
            return Self::default();
        }
        let tail = &data[data.len().saturating_sub(PLAN_TAIL_BYTES)..];
        Self::drawn(&mut FuzzRng::new(
            tail.iter().map(|byte| byte ^ PLAN_TAG).collect(),
        ))
    }

    /// A plain plan or a swizzle, with chance 1/2 each, from `stream`.
    fn drawn(stream: &mut FuzzRng) -> Self {
        if stream.random_bool(0.5) {
            Self::new(plain(stream))
        } else {
            Self::new(swizzle(stream))
        }
    }

    /// The clogs of the plan.
    pub fn clogs(&self) -> &[Clog] {
        &self.clogs
    }

    /// Whether the plan has no clog.
    pub const fn is_empty(&self) -> bool {
        self.clogs.is_empty()
    }
}

/// A direction with chance 1/3 each.
fn direction(stream: &mut FuzzRng) -> Dir {
    match stream.random_range(0..3u8) {
        0 => Dir::Send,
        1 => Dir::Receive,
        _ => Dir::Both,
    }
}

/// The clogs of a plain plan (see [`ClogPlan::draw`]).
fn plain(stream: &mut FuzzRng) -> Vec<Clog> {
    let window = steps(CLOG_WINDOW);
    (0..stream.random_range(1..=MAX_CLOGS))
        .map(|_| {
            let node = stream.random::<u8>();
            let dir = direction(stream);
            let length = stream.random_range(1..=steps(MAX_CLOG_LENGTH));
            let start = stream.random_range(0..=window - length);
            Clog {
                node,
                dir,
                start: CLOG_STEP * start,
                length: CLOG_STEP * length,
            }
        })
        .collect()
}

/// The clogs of a swizzle (see [`ClogPlan::draw`]), in node order.
fn swizzle(stream: &mut FuzzRng) -> Vec<Clog> {
    let count = stream.random_range(2..=MAX_CLOGS);
    let gaps = (count - 1) as u32;
    let first = stream.random_range(0..=u8::MAX - gaps as u8);
    let dir = direction(stream);
    let longest = steps(MAX_CLOG_LENGTH);
    let step = stream.random_range(1..=(longest - 1) / (2 * gaps));
    let hold = stream.random_range(1..=longest - 2 * gaps * step);
    let origin = stream.random_range(0..=steps(CLOG_WINDOW) - (2 * gaps * step + hold));
    // A uniform order of release: `order[r]` is the clog released with rank `r`.
    let mut order: Vec<usize> = (0..count).collect();
    for last in (1..count).rev() {
        order.swap(last, stream.random_range(0..=last));
    }
    let mut rank = vec![0u32; count];
    for (r, clog) in order.into_iter().enumerate() {
        rank[clog] = r as u32;
    }
    (0..count)
        .map(|i| {
            let start = origin + i as u32 * step;
            let end = origin + gaps * step + hold + rank[i] * step;
            Clog {
                node: first + i as u8,
                dir,
                start: CLOG_STEP * start,
                length: CLOG_STEP * (end - start),
            }
        })
        .collect()
}

/// The number of [`CLOG_STEP`]s in `span`.
fn steps(span: Duration) -> u32 {
    (span.as_millis() / CLOG_STEP.as_millis()) as u32
}

/// A fuzz target's input `inner` with the clog plan of its run.
///
/// It decodes `inner` from all the bytes, as the typed entry of a target with
/// input `I` does, and draws `plan` with [`ClogPlan::draw_some`] over the same
/// bytes. So every input of `I` decodes to the same `inner` here.
#[derive(Clone, Debug)]
pub struct Clogged<I> {
    /// The target's own input.
    pub inner: I,
    /// The clogs of the run.
    pub plan: ClogPlan,
}

impl<'a, I: Arbitrary<'a>> Clogged<I> {
    /// The plan of the fuzzer's input `data`: an input no longer than the
    /// minimum size of `I` (the shortest input the typed entry accepts) has the
    /// empty plan, so the empty and the minimal inputs keep their baseline
    /// scenario without clogs; every longer input has a plan with at least one
    /// clog ([`ClogPlan::draw_some`]).
    pub fn plan_of(data: &[u8]) -> ClogPlan {
        if data.len() <= I::size_hint(0).0 {
            return ClogPlan::default();
        }
        ClogPlan::draw_some(data)
    }
}

impl<'a, I: Arbitrary<'a>> Arbitrary<'a> for Clogged<I> {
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

    /// The lower bound of `I`. There is no upper bound: the plan reads bytes
    /// beyond those `I` needs, so an input longer than `I`'s upper bound can
    /// still give a different value.
    fn size_hint(depth: usize) -> (usize, Option<usize>) {
        (I::size_hint(depth).0, None)
    }

    fn try_size_hint(
        depth: usize,
    ) -> Result<(usize, Option<usize>), arbitrary::MaxRecursionReached> {
        Ok((I::try_size_hint(depth)?.0, None))
    }
}

impl<I> Clogged<I> {
    /// The input `inner` with the clogs `plan`.
    pub fn new(inner: I, plan: ClogPlan) -> Self {
        Self { inner, plan }
    }

    /// Runs `f` on the inner input with the plan armed on this thread: every
    /// [`attach`] that `f` reaches gets the plan. The plan is disarmed when `f`
    /// returns or unwinds. [`log`], [`log_origin`] and [`held_messages`] are
    /// cleared at the start.
    pub fn run<R>(self, f: impl FnOnce(I) -> R) -> R {
        LOG.with_borrow_mut(Vec::clear);
        LOG_ORIGIN.set(None);
        HELD.set(0);
        let _armed = Armed::new(self.plan);
        f(self.inner)
    }
}

/// One change of a node's hold: when the clogger applied it, counted from the
/// clogger's origin ([`log_origin`]: the call of [`attach`], or the onset given
/// to [`start`] for a plan prepared with [`prepare`]), the node, and whether
/// its sends and its receives are held from then on.
///
/// The clogger is a spawned task, and it stamps a change when it applies it,
/// on a poll at or after the change's planned time. Its first poll comes at
/// least one runtime cycle (1 ms by default in the deterministic runtime) after
/// it is spawned, so the first entry of a clog that starts at zero is not at
/// zero. Compare times against bounds, not exact values.
pub type HoldCall = (Duration, usize, bool, bool);

/// The hold of the current run and its clogger task, as [`start`],
/// [`release_all`], [`settle`] and [`wrap`] need them.
struct Active {
    /// The clogger, once started: `None` between [`prepare`] and [`start`].
    clogger: Option<Clogger>,
    /// An `Arc<Hold<P>>` for the key type `P` of the run's network.
    hold: Arc<dyn Any + Send + Sync>,
    /// Lifts everything `hold` holds ([`lift_any`]).
    lift: Lift,
}

/// Lifts everything a type-erased `Arc<Hold<P>>` holds ([`lift_any`]).
type Lift = fn(&(dyn Any + Send + Sync));

/// Lifts everything `hold`, a `Hold<P>`, holds ([`Hold::lift`]).
fn lift_any<P: Array>(hold: &(dyn Any + Send + Sync)) {
    if let Some(hold) = hold.downcast_ref::<Hold<P>>() {
        hold.lift();
    }
}

/// The clogger task of the current run.
struct Clogger {
    stop: oneshot::Sender<()>,
    handle: Handle<()>,
}

/// What the clogs of a run hold right now, shared by the clogger and every
/// receiver wrapped in the run.
struct Hold<P> {
    state: Mutex<HoldState<P>>,
}

struct HoldState<P> {
    /// The nodes whose sends are held.
    send: BTreeSet<P>,
    /// The nodes whose receives are held.
    receive: BTreeSet<P>,
    /// For each held pair, a receiver and an origin, how many pair holds
    /// hold it; a pair no pair hold holds has no entry.
    pairs: BTreeMap<(P, P), usize>,
    /// For each pair hold of the run ([`attach_pairs`]), the pairs it holds,
    /// each a receiver and an origin.
    owned: Vec<BTreeSet<(P, P)>>,
    /// One wake channel per wrapped receiver.
    wakers: Vec<mpsc::UnboundedSender<()>>,
    /// For each node, the messages its wrapped receivers have queued and not
    /// yet returned.
    queued: BTreeMap<P, usize>,
}

impl<P: Array> Hold<P> {
    const fn new() -> Self {
        Self {
            state: Mutex::new(HoldState {
                send: BTreeSet::new(),
                receive: BTreeSet::new(),
                pairs: BTreeMap::new(),
                owned: Vec::new(),
                wakers: Vec::new(),
                queued: BTreeMap::new(),
            }),
        }
    }

    /// A new wake channel, woken after each change of the hold.
    fn waker(&self) -> mpsc::UnboundedReceiver<()> {
        let (sender, receiver) = mpsc::unbounded_channel();
        self.state.lock().wakers.push(sender);
        receiver
    }

    fn set(&self, node: &P, send: bool, receive: bool) {
        let state = &mut *self.state.lock();
        for (set, on) in [(&mut state.send, send), (&mut state.receive, receive)] {
            if on {
                set.insert(node.clone());
            } else {
                set.remove(node);
            }
        }
    }

    /// Whether a message from `origin` to `me` is held.
    fn holds(state: &HoldState<P>, origin: &P, me: &P) -> bool {
        state.receive.contains(me)
            || state.send.contains(origin)
            || (!state.pairs.is_empty() && state.pairs.contains_key(&(me.clone(), origin.clone())))
    }

    /// Lifts every node's held directions and every pair, also for each pair
    /// hold, and wakes every wrapped receiver when that changed the hold.
    fn lift(&self) {
        let changed = {
            let state = &mut *self.state.lock();
            let changed =
                !(state.send.is_empty() && state.receive.is_empty() && state.pairs.is_empty());
            state.send.clear();
            state.receive.clear();
            state.pairs.clear();
            for owned in &mut state.owned {
                owned.clear();
            }
            changed
        };
        if changed {
            self.wake_all();
        }
    }

    /// Adds `delta` to the messages queued at `node`, or subtracts it.
    fn count(&self, node: &P, delta: isize) {
        let queued = &mut self.state.lock().queued;
        let count = queued.entry(node.clone()).or_default();
        *count = count.checked_add_signed(delta).expect("queued count");
        if *count == 0 {
            queued.remove(node);
        }
    }

    /// The messages queued at the nodes of `nodes`.
    fn queued_at(&self, nodes: &[P]) -> usize {
        let state = self.state.lock();
        nodes.iter().filter_map(|node| state.queued.get(node)).sum()
    }

    fn wake_all(&self) {
        for waker in &self.state.lock().wakers {
            // A dropped receiver has nothing left to deliver.
            let _ = waker.send(());
        }
    }
}

/// The network side of a wrapped [`Receiver`], which [`drain`] can read as
/// well: the receiver it wraps, what [`drain`] read from it and the receiver
/// has not taken yet, and what the receiver took and has not returned.
///
/// Every message gets a read number in the order it leaves the wrapped
/// receiver, so a read number below a mark means a message read before it.
struct Tap<P: Array, R> {
    shared: Arc<TapShared<P, R>>,
    /// The node and the hold the receiver is registered under for [`drain`]:
    /// `None` for a receiver no [`wrap`] returned.
    registration: Option<(P, Option<usize>)>,
}

/// A message taken from a [`Tap`], with its read number, or the wrapped
/// receiver's error.
type Taken<P, E> = Result<(u64, Message<P>), E>;

struct TapShared<P, R> {
    state: Mutex<TapState<P, R>>,
    /// What the receiver took and has not returned.
    kept: Arc<Kept<P>>,
}

/// What a wrapped receiver took from its [`Tap`] and has not returned, as
/// [`drain`] reads it.
struct Kept<P> {
    /// The read number of the earliest message, or `u64::MAX` when there is
    /// none.
    oldest: AtomicU64,
    /// How many messages of each origin; an origin with none has no entry.
    origins: Mutex<BTreeMap<P, usize>>,
}

impl<P: Array> Kept<P> {
    const fn new() -> Self {
        Self {
            oldest: AtomicU64::new(u64::MAX),
            origins: Mutex::new(BTreeMap::new()),
        }
    }

    fn oldest(&self) -> u64 {
        self.oldest.load(Ordering::Relaxed)
    }

    /// Shows the earliest message of `queue`, the receiver's messages by
    /// origin, and how many of them come from `origin`, whose count just
    /// changed.
    fn show(&self, queue: &BTreeMap<P, VecDeque<(u64, IoBuf)>>, origin: &P) {
        let oldest = queue
            .values()
            .filter_map(|queue| queue.front().map(|(at, _)| *at))
            .min()
            .unwrap_or(u64::MAX);
        self.oldest.store(oldest, Ordering::Relaxed);
        let origins = &mut *self.origins.lock();
        match (
            queue.get(origin).map(VecDeque::len),
            origins.get_mut(origin),
        ) {
            (Some(len), Some(count)) => *count = len,
            (Some(len), None) => {
                origins.insert(origin.clone(), len);
            }
            (None, _) => {
                origins.remove(origin);
            }
        }
    }
}

struct TapState<P, R> {
    inner: R,
    /// What [`drain`] read from `inner` and the receiver has not taken yet,
    /// each with its read number.
    read: VecDeque<(u64, Message<P>)>,
    /// The read number of the next message read from `inner`.
    next: u64,
    /// The waker of the receiver's last wait on `inner`, which [`drain`]
    /// leaves registered when it reads `inner`.
    waker: Option<Waker>,
}

impl<P: Array, R> Tap<P, R> {
    fn new(inner: R) -> Self {
        Self {
            shared: Arc::new(TapShared {
                state: Mutex::new(TapState {
                    inner,
                    read: VecDeque::new(),
                    next: 0,
                    waker: None,
                }),
                kept: Arc::new(Kept::new()),
            }),
            registration: None,
        }
    }

    /// Where the receiver shows what it took and has not returned.
    fn kept(&self) -> Arc<Kept<P>> {
        self.shared.kept.clone()
    }
}

impl<P: Array, R: commonware_p2p::Receiver<Name = P>> Tap<P, R> {
    /// The next message, read now or earlier, if one is ready. Nothing is
    /// awaited.
    fn try_take(&self) -> Option<Taken<P, R::Error>> {
        let state = &mut *self.shared.state.lock();
        if let Some(message) = state.read.pop_front() {
            return Some(Ok(message));
        }
        let message = state.inner.recv().now_or_never()?;
        Some(message.map(|message| state.number(message)))
    }

    /// The next message. Each poll reads the wrapped receiver with a new
    /// `recv` and drops it before it returns, so the receiver never stays
    /// borrowed across an await and [`drain`] can read it meanwhile; the
    /// waker of the last poll stays registered, as the wrapped receiver's
    /// `recv` keeps nothing else between polls, and the tap keeps it for
    /// [`drain`]. A dropped future loses nothing.
    async fn take(&self) -> Taken<P, R::Error> {
        future::poll_fn(|cx| {
            let state = &mut *self.shared.state.lock();
            if let Some(message) = state.read.pop_front() {
                return Poll::Ready(Ok(message));
            }
            if !state
                .waker
                .as_ref()
                .is_some_and(|waker| waker.will_wake(cx.waker()))
            {
                state.waker = Some(cx.waker().clone());
            }
            let polled = pin!(state.inner.recv()).poll(cx);
            polled.map(|message| message.map(|message| state.number(message)))
        })
        .await
    }

    fn capacity(&self) -> NonZeroUsize {
        self.shared.state.lock().inner.capacity()
    }
}

impl<P: Array, R: commonware_p2p::Receiver<Name = P>> Tap<P, R> {
    /// Registers the receiver of `node` for [`drain`], behind the hold at
    /// `hold` (its address) or plain.
    fn register(mut self, node: P, hold: Option<usize>) -> Self {
        let taps = Taps::<P>::current().unwrap_or_else(|| {
            let taps = Arc::new(Taps {
                receivers: Mutex::new(Vec::new()),
            });
            TAPS.set(Some(taps.clone()));
            taps
        });
        let shared: Arc<dyn Drainable> = self.shared.clone();
        {
            let mut receivers = taps.receivers.lock();
            receivers.retain(|(_, _, tap)| tap.strong_count() > 0);
            receivers.push((node.clone(), hold, Arc::downgrade(&shared)));
        }
        self.registration = Some((node, hold));
        self
    }
}

impl<P: Array> Tap<P, simulated::Receiver<P>> {
    /// Splits the wrapped receiver ([`simulated::Receiver::split_with`]) into
    /// two taps registered as this one was. What [`drain`] read and the
    /// receiver has not taken goes to the halves as `router` routes it, in
    /// read order and ahead of what arrives later.
    fn split_with<E: Spawner, Rt: SplitRouter<P>>(self, context: E, router: Rt) -> (Self, Self) {
        let Ok(shared) = Arc::try_unwrap(self.shared) else {
            unreachable!("only the receiver holds its tap");
        };
        let state = shared.state.into_inner();
        let (mut first, mut second) = (Vec::new(), Vec::new());
        for (_, message) in state.read {
            match router(&message) {
                SplitTarget::None => {}
                SplitTarget::Primary => first.push(message),
                SplitTarget::Secondary => second.push(message),
                SplitTarget::Both => {
                    first.push(message.clone());
                    second.push(message);
                }
            }
        }
        let (primary, secondary) = state.inner.split_with(context, router);
        let half = |inner, read: Vec<Message<P>>| {
            let tap = Self::new(inner);
            {
                let state = &mut *tap.shared.state.lock();
                for message in read {
                    let message = state.number(message);
                    state.read.push_back(message);
                }
            }
            match &self.registration {
                Some((node, hold)) => tap.register(node.clone(), *hold),
                None => tap,
            }
        };
        (half(primary, first), half(secondary, second))
    }
}

impl<P, R> TapState<P, R> {
    /// Gives `message`, just read from `inner`, its read number.
    const fn number(&mut self, message: Message<P>) -> (u64, Message<P>) {
        let at = self.next;
        self.next += 1;
        (at, message)
    }
}

impl<P: Array, R: fmt::Debug> fmt::Debug for Tap<P, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.shared.state.lock();
        f.debug_struct("Tap")
            .field("inner", &state.inner)
            .field("read", &state.read.len())
            .finish()
    }
}

/// What [`drain`] reads of a wrapped receiver.
trait Drainable: Send + Sync {
    /// Reads every message the network has delivered to the receiver, and
    /// returns the read number of the next one.
    fn read_all(&self) -> u64;

    /// The read number of the earliest message read and not yet returned, or
    /// `u64::MAX` when there is none.
    fn oldest(&self) -> u64;

    /// How many messages read and not yet returned come from each origin
    /// that has any, in no particular order.
    fn backlog(&self) -> Vec<usize>;
}

impl<P: Array, R: commonware_p2p::Receiver<Name = P>> Drainable for TapShared<P, R> {
    /// Reads with the waker of the receiver's last wait, so the wait that
    /// the read empties the wrapped receiver under still wakes at the next
    /// delivery.
    fn read_all(&self) -> u64 {
        let state = &mut *self.state.lock();
        let waker = state.waker.clone().unwrap_or_else(|| Waker::noop().clone());
        let mut cx = task::Context::from_waker(&waker);
        loop {
            let polled = pin!(state.inner.recv()).poll(&mut cx);
            let Poll::Ready(Ok(message)) = polled else {
                return state.next;
            };
            let message = state.number(message);
            state.read.push_back(message);
        }
    }

    fn oldest(&self) -> u64 {
        let read = self
            .state
            .lock()
            .read
            .front()
            .map_or(u64::MAX, |(at, _)| *at);
        read.min(self.kept.oldest())
    }

    fn backlog(&self) -> Vec<usize> {
        let mut origins = self.kept.origins.lock().clone();
        for (_, (origin, _)) in &self.state.lock().read {
            *origins.entry(origin.clone()).or_default() += 1;
        }
        origins.into_values().collect()
    }
}

/// The receivers [`wrap`] returned on this thread, for [`drain`], each with
/// its node and the address of the hold it is behind, if any. A dropped
/// receiver's entry no longer counts.
struct Taps<P> {
    receivers: Mutex<Vec<Registration<P>>>,
}

/// A receiver in [`Taps`]: its node, the address of its hold, if any, and its
/// tap.
type Registration<P> = (P, Option<usize>, Weak<dyn Drainable>);

/// A receiver's tap and the read number of the first message a [`drain`] does
/// not wait for.
type Mark = (Weak<dyn Drainable>, u64);

impl<P: Array> Taps<P> {
    /// The receivers of key type `P` on this thread, if any were registered.
    fn current() -> Option<Arc<Self>> {
        TAPS.with_borrow(Clone::clone)
            .and_then(|taps| taps.downcast::<Self>().ok())
    }

    /// Reads all that the network delivered to each live receiver of `nodes`
    /// that is plain or behind the hold at `released`, and returns each with
    /// its mark, the read number of the next message, and the longest
    /// [`release_time`] of what those receivers then hold, on a runtime whose
    /// clock advances `cycle` per round of polls.
    fn marks(
        &self,
        nodes: &[P],
        released: Option<usize>,
        cycle: Duration,
    ) -> (Vec<Mark>, Duration) {
        let receivers: Vec<_> = self
            .receivers
            .lock()
            .iter()
            .filter(|(node, hold, _)| nodes.contains(node) && (hold.is_none() || *hold == released))
            .map(|(_, hold, tap)| (tap.clone(), hold.is_some()))
            .collect();
        let mut longest = Duration::ZERO;
        let marks = receivers
            .into_iter()
            .filter_map(|(tap, held)| {
                let shared = tap.upgrade()?;
                let mark = shared.read_all();
                longest = longest.max(release_time(&shared.backlog(), held, cycle));
                Some((tap, mark))
            })
            .collect();
        (marks, longest)
    }
}

/// The time a wrapped receiver, behind a released hold when `held`, needs to
/// return `backlog`, what it holds of each origin, on a runtime whose clock
/// advances `cycle` per round of polls, as [`drain`] states for its limit:
/// plain, `largest * INTERVAL` with at most `SENDERS` origins and
/// `largest * INTERVAL + (count - largest) * INTERVAL / SENDERS` with more;
/// held, `count * cycle`.
fn release_time(backlog: &[usize], held: bool, cycle: Duration) -> Duration {
    let times = |interval: Duration, count: usize| {
        interval.saturating_mul(u32::try_from(count).unwrap_or(u32::MAX))
    };
    let count: usize = backlog.iter().sum();
    if held {
        return times(cycle, count);
    }
    let largest = backlog.iter().copied().max().unwrap_or(0);
    let own = times(INTERVAL, largest);
    if backlog.len() <= SENDERS {
        return own;
    }
    own.saturating_add(times(INTERVAL / SENDERS as u32, count - largest))
}

/// The address of `hold`, which identifies it in [`Taps`].
fn address<P>(hold: &Arc<Hold<P>>) -> usize {
    Arc::as_ptr(hold) as usize
}

thread_local! {
    static ARMED: RefCell<Option<ClogPlan>> = const { RefCell::new(None) };
    static ACTIVE: RefCell<Option<Active>> = const { RefCell::new(None) };
    /// The fallback of the onset gate of the current run, inside [`gated`].
    static GATE: Cell<Option<Duration>> = const { Cell::new(None) };
    /// Opens the onset gate of the clogger of the current run, until
    /// [`progressed`] takes it. Kept apart from [`ACTIVE`], so that a
    /// progress watch can still open it while [`settle`] waits; [`settle`],
    /// [`release_all`] and the end of the armed plan clear it once the clogger
    /// has ended.
    static GATE_OPEN: RefCell<Option<oneshot::Sender<()>>> = const { RefCell::new(None) };
    static CLOGGED: Cell<bool> = const { Cell::new(false) };
    static LOG: RefCell<Vec<HoldCall>> = const { RefCell::new(Vec::new()) };
    /// The origin of the last clogger spawned on this thread, for [`log_origin`].
    static LOG_ORIGIN: Cell<Option<SystemTime>> = const { Cell::new(None) };
    static HELD: Cell<usize> = const { Cell::new(0) };
    /// The hold that the last [`release_all`] released, an `Arc<Hold<P>>`,
    /// for [`drain`]. Cleared when an armed plan starts or ends, and by
    /// [`attach`], [`prepare`] and [`settle`], so no later run sees it.
    static RELEASED: RefCell<Option<Arc<dyn Any + Send + Sync>>> = const { RefCell::new(None) };
    /// The pair hold of the current run, an `Arc<Hold<P>>`, and its [`Lift`].
    /// Cleared by [`attach`] and [`prepare`], so no later run sees it.
    static PAIRS: RefCell<Option<(Arc<dyn Any + Send + Sync>, Lift)>> = const { RefCell::new(None) };
    /// The receivers [`wrap`] returned on this thread, an `Arc<Taps<P>>`.
    static TAPS: RefCell<Option<Arc<dyn Any + Send + Sync>>> = const { RefCell::new(None) };
    /// The [`drain`] calls waiting on this thread.
    static DRAINS: Cell<usize> = const { Cell::new(0) };
    /// The planted fault of [`unpaced`]: set while held receivers release
    /// with no pacing.
    static UNPACED: Cell<bool> = const { Cell::new(false) };
    /// The capacity held receivers report under [`capacity`], if any.
    static CAPACITY: Cell<Option<NonZeroUsize>> = const { Cell::new(None) };
    /// The planted fault of [`stalled`]: set while a release frees nothing.
    static STALLED: Cell<bool> = const { Cell::new(false) };
    /// Set by a [`release_all`] under [`stalled`]: held receivers then return
    /// nothing more.
    static STALL_RELEASED: Cell<bool> = const { Cell::new(false) };
}

/// Restores a thread-local test setting when dropped.
struct Restore<T: Copy + 'static>(&'static std::thread::LocalKey<Cell<T>>, T);

impl<T: Copy + 'static> Drop for Restore<T> {
    fn drop(&mut self) {
        self.0.set(self.1);
    }
}

/// Runs `f` with a planted fault in every hold-and-release layer on this
/// thread (held receivers, the receivers' per-origin pacing, continuation
/// gates, the packet pump): a release returns everything it frees in one poll,
/// with no yield and without first reading what arrived meanwhile, and a plain
/// receiver reads everything the network has ready and returns the earliest
/// message it read, with no pacing and no yield. Planted-fault controls
/// use it, and [`with_burst_release`] for runs that draw unclog bursts: a
/// bounded mailbox behind such a layer overflows at a release of more messages
/// than it holds. The fault is cleared when `f` returns or unwinds.
#[doc(hidden)]
pub fn unpaced<R>(f: impl FnOnce() -> R) -> R {
    let _restore = Restore(&UNPACED, UNPACED.replace(true));
    f()
}

/// Whether hold-and-release layers pace their releases: false only inside
/// [`unpaced`].
#[doc(hidden)]
pub fn paced() -> bool {
    !UNPACED.get()
}

/// Runs `f` releasing unpaced ([`unpaced`]) when `burst` is set, and as is
/// otherwise: a clog's release and a receiver's drain then hand the consumer
/// everything they free at once, as a congested link that clears does. Only
/// a runner whose consumers read every channel without a bounded mailbox in
/// between takes a burst (see the module documentation).
pub fn with_burst_release<R>(burst: bool, f: impl FnOnce() -> R) -> R {
    if burst { unpaced(f) } else { f() }
}

/// Runs `f` with every held receiver reporting `capacity` in place of its
/// network's, so a mailbox sized from it holds `capacity` messages. Only the
/// planted-fault controls of drop checks use it, with and without
/// [`unpaced`]. The setting is cleared when `f` returns or unwinds.
///
/// # Panics
///
/// Panics if `capacity` is one: a release returns at least one message at
/// one instant, and two instants can reach a mailbox of one between two runs
/// of its consumer.
#[doc(hidden)]
pub fn capacity<R>(capacity: NonZeroUsize, f: impl FnOnce() -> R) -> R {
    assert!(
        capacity.get() >= 2,
        "a held receiver's capacity is at least two"
    );
    let _restore = Restore(&CAPACITY, CAPACITY.replace(Some(capacity)));
    f()
}

/// Runs `f` with a planted fault in every held receiver on this thread: once
/// a [`release_all`] has released the holds, a held receiver returns nothing
/// more, as a drain that never empties its queue, so no node reads a message
/// after the release. Planted-fault controls of the progress checks use it.
/// The fault is cleared when `f` returns or unwinds.
#[doc(hidden)]
pub fn stalled<R>(f: impl FnOnce() -> R) -> R {
    let _released = Restore(&STALL_RELEASED, STALL_RELEASED.replace(false));
    let _restore = Restore(&STALLED, STALLED.replace(true));
    f()
}

/// Arms a plan for the life of the guard. The guard restores the state of an
/// enclosing guard when it drops, and a clogged inner run leaves the enclosing
/// run clogged ([`clogged_run`]), so a plan armed inside another run's (a fault
/// profile's inside a fault envelope's) does not disarm the outer one.
struct Armed {
    armed: Option<ClogPlan>,
    active: Option<Active>,
    released: Option<Arc<dyn Any + Send + Sync>>,
    gate_open: Option<oneshot::Sender<()>>,
    clogged: bool,
}

impl Armed {
    fn new(plan: ClogPlan) -> Self {
        Self {
            armed: ARMED.replace(Some(plan)),
            active: ACTIVE.take(),
            released: RELEASED.take(),
            gate_open: GATE_OPEN.take(),
            clogged: CLOGGED.replace(false),
        }
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        let enclosed = self.armed.is_some();
        let clogged = CLOGGED.get();
        ARMED.set(self.armed.take());
        ACTIVE.set(self.active.take());
        RELEASED.set(self.released.take());
        GATE_OPEN.set(self.gate_open.take());
        CLOGGED.set(self.clogged || (enclosed && clogged));
    }
}

/// Starts the armed plan on a network that has started.
///
/// With no armed plan, or an empty one, it returns at once: it creates no child
/// context, spawns no task, draws nothing from the runtime and creates no hold,
/// so the run is the same as without the call, and [`wrap`] gives plain
/// receivers. Otherwise it creates the hold of the run, which every later
/// [`wrap`] on this thread joins, and spawns one task (`clogger`) that applies
/// the plan from now on. The task changes the hold each time a node's held
/// directions change, with both directions from the clogs then active on the
/// node, wakes every wrapped receiver after each change, and ends after the
/// last clog ends, with nothing held. A later [`attach`] in the same run
/// replaces the task and the hold as the ones that [`release_all`], [`settle`]
/// and [`wrap`] reach. Inside [`gated`], the task first waits for the gate.
pub fn attach<P: Array>(context: &deterministic::Context, participants: &[P]) {
    RELEASED.set(None);
    PAIRS.set(None);
    let Some(plan) = ARMED.with_borrow(|armed| armed.clone()) else {
        return;
    };
    if plan.is_empty() || participants.is_empty() {
        return;
    }
    CLOGGED.set(true);
    let hold = Arc::new(Hold::<P>::new());
    let (gate, opened) = match GATE.get() {
        Some(fallback) => {
            let (gate, opened) = oneshot::channel();
            (Some(gate), Some((opened, fallback)))
        }
        None => (None, None),
    };
    GATE_OPEN.set(gate);
    let clogger = spawn_clogger(
        context,
        hold.clone(),
        participants,
        plan,
        context.current(),
        opened,
    );
    ACTIVE.set(Some(Active {
        clogger: Some(clogger),
        hold,
        lift: lift_any::<P>,
    }));
}

/// The first step of a run whose clogs start after a lead-in: creates the hold
/// of the run, which every later [`wrap`] on this thread joins, with nothing
/// held and no clogger. [`start`] then starts the clogs; until it does, a
/// wrapped receiver only forwards. The run counts as clogged
/// ([`clogged_run`]) from here.
///
/// With no armed plan, an empty one, or no participants it returns at once:
/// it creates no hold, so [`wrap`] gives plain receivers and the run is the
/// same as without the call.
pub fn prepare<P: Array>(participants: &[P]) {
    RELEASED.set(None);
    PAIRS.set(None);
    if !armed() || participants.is_empty() {
        return;
    }
    CLOGGED.set(true);
    ACTIVE.set(Some(Active {
        clogger: None,
        hold: Arc::new(Hold::<P>::new()),
        lift: lift_any::<P>,
    }));
}

/// The second step after [`prepare`]: fits the armed plan into `window`
/// ([`ClogPlan::fit`]) and spawns the clogger, which applies the plan with its
/// times counted from `onset`, the start of the fault phase, as [`attach`] does
/// but with no onset gate. A change whose time has passed when the clogger
/// starts (the run set up other faults after `onset`) applies at its first
/// poll. So every clog holds only between `onset` and `window` after it.
///
/// Without a prepared hold for the key type `P`, or once the clogger has
/// started, it does nothing and creates no context.
pub fn start<P: Array>(
    context: &deterministic::Context,
    participants: &[P],
    onset: SystemTime,
    window: Duration,
) {
    let Some(mut plan) = ARMED.with_borrow(|armed| armed.clone()) else {
        return;
    };
    let Some(hold) = ACTIVE.with_borrow(|active| {
        active
            .as_ref()
            .filter(|active| active.clogger.is_none())
            .and_then(|active| active.hold.clone().downcast::<Hold<P>>().ok())
    }) else {
        return;
    };
    plan.fit(window);
    let clogger = spawn_clogger(context, hold, participants, plan, onset, None);
    ACTIVE.with_borrow_mut(|active| {
        if let Some(active) = active {
            active.clogger = Some(clogger);
        }
    });
}

/// Spawns the clogger of `plan` over `hold`, with its times counted from
/// `origin`.
fn spawn_clogger<P: Array>(
    context: &deterministic::Context,
    hold: Arc<Hold<P>>,
    participants: &[P],
    plan: ClogPlan,
    origin: SystemTime,
    gate: Option<(oneshot::Receiver<()>, Duration)>,
) -> Clogger {
    let (stop, stopped) = oneshot::channel();
    let participants = participants.to_vec();
    LOG_ORIGIN.set(Some(origin));
    let handle = context
        .child("clogger")
        .spawn(move |context| clogger(context, hold, participants, plan, origin, gate, stopped));
    Clogger { stop, handle }
}

/// Runs `f` with the onset of every clog of the armed plan gated on progress:
/// the clogger of each [`attach`] that `f` reaches holds nothing until
/// [`progressed`] is called, or until `fallback` after [`attach`], whichever
/// comes first. A run that never reaches the gate keeps the plan ungated.
///
/// # Panics
///
/// Panics if `fallback` is longer than [`CLOG_WINDOW`], past which no clog
/// holds anything.
pub fn gated<R>(fallback: Duration, f: impl FnOnce() -> R) -> R {
    assert!(
        fallback <= CLOG_WINDOW,
        "the onset gate must open within the clog window"
    );
    struct Gate(Option<Duration>, Option<oneshot::Sender<()>>);
    impl Drop for Gate {
        fn drop(&mut self) {
            GATE.set(self.0);
            GATE_OPEN.set(self.1.take());
        }
    }
    let _gate = Gate(GATE.replace(Some(fallback)), GATE_OPEN.take());
    f()
}

/// Opens the onset gate of this run's clogger: called by a runner at the
/// run's first progress. Without a clogger waiting on a gate it does nothing.
pub fn progressed() {
    if let Some(gate) = GATE_OPEN.take() {
        gate.send_lossy(());
    }
}

/// Opens this run's onset gate ([`progressed`]) from a task spawned on
/// `context` once the future of `progress` completes, such as at a run's first
/// finalized view or delivered block. The task gives up at the gate's
/// fallback. Unless this run's clogger waits on a gate it calls nothing and
/// spawns nothing, so an ungated run is unchanged.
pub fn open_when<F>(context: &deterministic::Context, progress: impl FnOnce() -> F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let Some(fallback) = GATE.get().filter(|_| gate_waits()) else {
        return;
    };
    let progress = progress();
    context
        .child("clog_onset")
        .spawn(move |context| async move {
            select! {
                _ = progress => progressed(),
                _ = context.sleep(fallback) => {},
            }
        });
}

/// Whether this run's clogger waits on an onset gate that [`progressed`] has
/// not opened and its fallback has not passed. A runner spawns its progress
/// watch only then.
pub fn gate_waits() -> bool {
    GATE.get().is_some()
        && GATE_OPEN.with_borrow(|gate| gate.as_ref().is_some_and(|gate| !gate.is_closed()))
}

/// Stops the clogs of this run at once and releases everything held, the
/// pairs of every pair hold ([`attach_pairs`]) included; a clog that has not
/// started never starts. Use it at a heal point, after the heal call. Later
/// registrations get plain receivers, or join the pair hold while one is
/// attached. What the released receivers still queue then leaves paced, as
/// their consumers read it; [`drain`] waits for it.
///
/// With no clogger it returns at once, with no await point.
pub async fn release_all() {
    if STALLED.get() {
        STALL_RELEASED.set(true);
    }
    let pairs = PAIRS.with_borrow(Clone::clone);
    let Some(Active {
        clogger,
        hold,
        lift,
    }) = ACTIVE.take()
    else {
        match pairs {
            Some((hold, lift)) => {
                lift(&*hold);
                RELEASED.set(Some(hold));
            }
            None => RELEASED.set(None),
        }
        return;
    };
    RELEASED.set(Some(hold.clone()));
    if let Some(Clogger { stop, handle }) = clogger {
        stop.send_lossy(());
        let _ = handle.await;
    }
    lift(&*hold);
    if let Some((pairs, lift)) = pairs
        && Arc::as_ptr(&pairs).cast::<u8>() != Arc::as_ptr(&hold).cast::<u8>()
    {
        lift(&*pairs);
    }
    GATE_OPEN.set(None);
}

/// A [`drain`] waiting on this thread, counted in `DRAINS` while it lives.
struct Waiting;

impl Waiting {
    fn start() -> Self {
        DRAINS.set(DRAINS.get() + 1);
        Self
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        DRAINS.set(DRAINS.get() - 1);
    }
}

/// How often [`drain`] looks at the queues.
const DRAIN_POLL: Duration = Duration::from_millis(1);

/// Waits until the wrapped receivers of every node of `nodes` that are plain
/// or behind the hold the last [`release_all`] released have returned every
/// message the network had delivered to them when it was called, and those
/// behind that hold every message they queued, or until its limit passes;
/// returns whether they did. It reads first what the network
/// delivered and no receiver read yet, so a message still in the network's
/// receiver counts as one in a receiver's queue does. A message delivered
/// after the call does not extend the wait for the first set, but a receiver
/// behind the released hold must also end with an empty queue, so a message
/// it queues after the call does. A receiver returns a message only when its
/// consumer reads it, so a node that reads nothing keeps its messages and the
/// wait ends at the limit; a dropped receiver's messages no longer count.
///
/// The limit is `base` plus the longest one of those receivers needs to return
/// what it holds when the call starts, what it read from the network then
/// included, while its consumer keeps reading. A plain receiver paces each
/// origin at one message per quota interval (1/1,024 s) and all origins
/// together at four per interval, and returns the earliest-read message whose
/// origin has room. With at most four origins holding messages, the
/// receiver-wide pace leaves each of them its own, so it needs its largest
/// origin backlog times the interval. With more, earlier-read messages of the
/// other origins can take every receiver-wide turn first, so it needs at most
/// its largest origin backlog times the interval plus the rest of its backlog
/// times a quarter of the interval. A receiver behind the released hold returns
/// its queue at the receiver-wide pace, at least one message each time the
/// runtime's clock advances a cycle, so it needs at most its whole backlog
/// times the cycle: the runtime's default ([`deterministic::Config::cycle`]),
/// which every runtime that wraps its receivers here keeps. It waits for room
/// on the runtime's clock and never wakes its own task, so a task that reads
/// several such receivers together reads none of them slower. Its first wait
/// may be longer, while the receiver-wide allowance refills from what the
/// receiver returned before its queue formed: less than `capacity` times a
/// quarter of the quota interval (1 s to 1.75 s at the capacities of 4,096 to
/// 7,168 that committees of four to seven peers get at a quota burst of
/// 1,024). The plain receivers' waits on the runtime's clock
/// add at most a few milliseconds. Both fit in the 10 s `base` the progress
/// checks pass. Under [`unpaced`] the receivers return what they hold at once,
/// and the limit is `base`. Nothing that happens after the call changes the
/// limit, and with nothing to return it is `base`.
///
/// With nothing delivered and not returned at those nodes it returns true at
/// once, with no await point.
pub async fn drain<P: Array>(
    context: &deterministic::Context,
    nodes: &[P],
    base: Duration,
) -> bool {
    drain_within(context, nodes, base).await.is_ok()
}

/// [`drain`], returning its limit when the limit passes.
pub(crate) async fn drain_within<P: Array>(
    context: &deterministic::Context,
    nodes: &[P],
    base: Duration,
) -> Result<(), Duration> {
    let hold = RELEASED
        .with_borrow(Clone::clone)
        .and_then(|hold| hold.downcast::<Hold<P>>().ok());
    let cycle = deterministic::Config::default().cycle().get();
    let (marks, release) = Taps::<P>::current()
        .map(|taps| taps.marks(nodes, hold.as_ref().map(address), cycle))
        .unwrap_or_default();
    let pending = || {
        hold.as_ref().is_some_and(|hold| hold.queued_at(nodes) > 0)
            || marks
                .iter()
                .any(|(tap, mark)| tap.upgrade().is_some_and(|tap| tap.oldest() < *mark))
    };
    if !pending() {
        return Ok(());
    }
    let limit = if paced() {
        base.saturating_add(release)
    } else {
        base
    };
    let _waiting = Waiting::start();
    let started = context.current();
    let elapsed = || {
        context
            .current()
            .duration_since(started)
            .unwrap_or_default()
    };
    let drained = loop {
        if !pending() {
            break true;
        }
        if elapsed() >= limit {
            break false;
        }
        context.sleep(DRAIN_POLL).await;
    };
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        let waited = elapsed();
        eprintln!("clog: drain limit={limit:?} waited={waited:?} drained={drained}");
    }
    if drained { Ok(()) } else { Err(limit) }
}

/// Waits until the clogger of this run has applied its last event and released
/// everything held: at most [`CLOG_WINDOW`] after [`attach`]. Use it where a
/// liveness wait starts with no heal point before it. Later registrations get
/// plain receivers.
///
/// With no clogger it returns at once, with no await point.
pub async fn settle() {
    RELEASED.set(None);
    let Some(Active { clogger, .. }) = ACTIVE.take() else {
        return;
    };
    if let Some(Clogger { stop, handle }) = clogger {
        let _ = handle.await;
        drop(stop);
    }
    GATE_OPEN.set(None);
}

/// Whether a plan with at least one clog is armed on this thread, so that
/// [`attach`] would start it. A network builder whose network takes its own
/// context by value checks it before it creates the context for [`attach`], so an
/// unarmed run creates no context.
pub fn armed() -> bool {
    ARMED.with_borrow(|armed| armed.as_ref().is_some_and(|plan| !plan.is_empty()))
}

/// Whether this run attached a plan with at least one clog. Checks that assume
/// no network fault read it. False outside [`Clogged::run`].
pub fn clogged_run() -> bool {
    CLOGGED.get()
}

/// The hold changes of the last clogged run on this thread, in order, each
/// stamped when the clogger applied it (see [`HoldCall`]). Cleared when
/// [`Clogged::run`] starts.
pub fn log() -> Vec<HoldCall> {
    LOG.with_borrow(Clone::clone)
}

/// The instant the times of [`log`] count from: the origin of the last
/// clogger on this thread, or `None` before one starts. Cleared when
/// [`Clogged::run`] starts.
pub fn log_origin() -> Option<SystemTime> {
    LOG_ORIGIN.get()
}

/// The number of messages that wrapped receivers queued because a clog or a
/// pair hold held them, on this thread. Cleared when [`Clogged::run`] starts and
/// by [`attach_pairs`].
pub fn held_messages() -> usize {
    HELD.get()
}

/// The messages that wrapped receivers queued in the current run: what
/// [`held_messages`] counts, inside a clogged run or a run with a pair hold;
/// zero in any other run, which holds nothing. A failure message reads it,
/// since [`held_messages`] keeps the last such run's count on this thread.
pub fn held_this_run() -> usize {
    if clogged_run() || pair_hold_attached() {
        HELD.get()
    } else {
        0
    }
}

/// Whether a pair hold is attached on this thread ([`attach_pairs`], until
/// [`detach_pairs`]).
pub fn pair_hold_attached() -> bool {
    PAIRS.with_borrow(Option::is_some)
}

/// One pair hold of a run (see [`attach_pairs`]): which origins' messages to
/// which receivers it holds now. Its clones are the same pair hold.
pub struct PairHold<P: Array> {
    hold: Arc<Hold<P>>,
    /// Its index in [`HoldState::owned`].
    owner: usize,
}

impl<P: Array> Clone for PairHold<P> {
    fn clone(&self) -> Self {
        Self {
            hold: self.hold.clone(),
            owner: self.owner,
        }
    }
}

impl<P: Array> PairHold<P> {
    /// Holds exactly the directed pairs of `pairs`, each an origin and a
    /// receiver, from now on, and wakes every wrapped receiver. A pair this
    /// pair hold held and is not in `pairs` is released by it: once no other
    /// pair hold of the run holds it, its receiver delivers what it queued from
    /// that origin, in arrival order.
    pub fn hold_only(&self, pairs: impl IntoIterator<Item = (P, P)>) {
        let wanted: BTreeSet<(P, P)> = pairs
            .into_iter()
            .map(|(origin, receiver)| (receiver, origin))
            .collect();
        {
            let state = &mut *self.hold.state.lock();
            let held = std::mem::take(&mut state.owned[self.owner]);
            for pair in held.difference(&wanted) {
                if let Some(count) = state.pairs.get_mut(pair) {
                    *count -= 1;
                    if *count == 0 {
                        state.pairs.remove(pair);
                    }
                }
            }
            for pair in wanted.difference(&held) {
                *state.pairs.entry(pair.clone()).or_default() += 1;
            }
            state.owned[self.owner] = wanted;
        }
        self.hold.wake_all();
    }

    /// Releases every pair this pair hold holds: [`hold_only`](Self::hold_only)
    /// with none.
    pub fn release(&self) {
        self.hold_only(std::iter::empty());
    }

    /// The pairs that any pair hold of the run holds now, each an origin and a
    /// receiver.
    pub fn held(&self) -> Vec<(P, P)> {
        let state = self.hold.state.lock();
        state
            .pairs
            .keys()
            .map(|(receiver, origin)| (origin.clone(), receiver.clone()))
            .collect()
    }
}

/// Starts a pair hold of this run, holding nothing, and clears
/// [`held_messages`]. Every later [`wrap`] on this thread joins the run's hold.
/// Call it after the network builder's [`attach`] or [`prepare`] and before it
/// registers the receivers it must reach. It creates no task and no context,
/// and draws nothing from the runtime.
///
/// A run has one hold: the pair hold joins the hold of the clogs while
/// [`attach`] or [`prepare`] has one, else the hold an earlier pair hold of
/// the run started, else a new one. Each pair hold keeps its own pairs, so one
/// releasing a pair does not release it for another.
pub fn attach_pairs<P: Array>() -> PairHold<P> {
    let shared = ACTIVE
        .with_borrow(|active| active.as_ref().map(|active| active.hold.clone()))
        .or_else(|| PAIRS.with_borrow(|pairs| pairs.as_ref().map(|(hold, _)| hold.clone())))
        .and_then(|hold| hold.downcast::<Hold<P>>().ok());
    let hold = shared.unwrap_or_else(|| Arc::new(Hold::<P>::new()));
    PAIRS.set(Some((hold.clone(), lift_any::<P>)));
    HELD.set(0);
    let owner = {
        let state = &mut *hold.state.lock();
        state.owned.push(BTreeSet::new());
        state.owned.len() - 1
    };
    PairHold { hold, owner }
}

/// Ends the pair holds of this run: later registrations get plain receivers.
/// Receivers wrapped before keep its hold.
pub fn detach_pairs() {
    PAIRS.set(None);
}

/// What each node holds, sends and receives, when the clogs in `active` hold.
fn holds(plan: &ClogPlan, active: &[bool], nodes: usize) -> Vec<(bool, bool)> {
    let mut holds = vec![(false, false); nodes];
    for (clog, _) in plan.clogs().iter().zip(active).filter(|(_, on)| **on) {
        let hold = &mut holds[clog.node as usize % nodes];
        hold.0 |= clog.dir.send();
        hold.1 |= clog.dir.receive();
    }
    holds
}

async fn clogger<P: Array>(
    context: deterministic::Context,
    hold: Arc<Hold<P>>,
    participants: Vec<P>,
    plan: ClogPlan,
    origin: SystemTime,
    gate: Option<(oneshot::Receiver<()>, Duration)>,
    mut stopped: oneshot::Receiver<()>,
) {
    let nodes = participants.len();
    let mut events: Vec<(Duration, usize, bool)> = plan
        .clogs()
        .iter()
        .enumerate()
        .flat_map(|(index, clog)| [(clog.start, index, true), (clog.end(), index, false)])
        .collect();
    events.sort();

    let mut active = vec![false; plan.clogs().len()];
    let mut current = vec![(false, false); nodes];
    let mut next = 0;
    if let Some((opened, fallback)) = gate {
        // Nothing is held before the gate opens; the events up to then only
        // decide which clogs are active when it does. A gate dropped unopened,
        // by a later attach or the end of the run, opens at the fallback.
        let opened = async move {
            if opened.await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        let stop = select! {
            _ = &mut stopped => true,
            _ = opened => false,
            _ = context.sleep_until(origin + fallback) => false,
        };
        if stop {
            return;
        }
        let now = context.current().duration_since(origin).unwrap_or_default();
        while next < events.len() && events[next].0 <= now {
            let (_, index, on) = events[next];
            active[index] = on;
            next += 1;
        }
        let wanted = holds(&plan, &active, nodes);
        apply(
            &context,
            &hold,
            &participants,
            origin,
            &mut current,
            &wanted,
        );
    }
    while next < events.len() {
        let at = events[next].0;
        let stop = select! {
            _ = &mut stopped => true,
            _ = context.sleep_until(origin + at) => false,
        };
        if stop {
            break;
        }
        while next < events.len() && events[next].0 == at {
            let (_, index, on) = events[next];
            active[index] = on;
            next += 1;
        }
        let wanted = holds(&plan, &active, nodes);
        apply(
            &context,
            &hold,
            &participants,
            origin,
            &mut current,
            &wanted,
        );
    }
    let lifted = vec![(false, false); nodes];
    apply(
        &context,
        &hold,
        &participants,
        origin,
        &mut current,
        &lifted,
    );
}

/// Changes the hold of each node whose held directions differ between `current`
/// and `wanted`, records it in [`log`] (and on stderr when `CONSENSUS_FUZZ_LOG`
/// is set), and then wakes every wrapped receiver.
fn apply<P: Array>(
    context: &deterministic::Context,
    hold: &Hold<P>,
    participants: &[P],
    origin: SystemTime,
    current: &mut [(bool, bool)],
    wanted: &[(bool, bool)],
) {
    for (node, (now, want)) in current.iter_mut().zip(wanted).enumerate() {
        if now == want {
            continue;
        }
        let (send, receive) = *want;
        let elapsed = context.current().duration_since(origin).unwrap_or_default();
        hold.set(&participants[node], send, receive);
        LOG.with_borrow_mut(|log| log.push((elapsed, node, send, receive)));
        if std::env::var_os(FUZZ_LOG_ENV).is_some() {
            eprintln!("clog: at={elapsed:?} node={node} send={send} receive={receive}");
        }
        *now = *want;
    }
    hold.wake_all();
}

/// Wraps `receiver`, the receiver of node `key` on one channel, in the hold of
/// this run: the hold of the last [`attach`] on this thread, while no
/// [`release_all`] or [`settle`] has taken it, or else the pair hold of
/// [`attach_pairs`] until [`detach_pairs`]. With no such hold, or one for
/// another key type, the receiver is plain: it only forwards, paced per origin
/// as every [`Receiver`] is, by the clock of `context`.
pub fn wrap<P: Array>(
    context: &deterministic::Context,
    key: &P,
    receiver: simulated::Receiver<P>,
) -> Receiver<P> {
    wrap_any(context, key, receiver)
}

/// [`wrap`] over any receiver `receiver` of node `key`, registered for
/// [`drain`].
fn wrap_any<P: Array, R: commonware_p2p::Receiver<Name = P>>(
    context: &deterministic::Context,
    key: &P,
    receiver: R,
) -> Receiver<P, R> {
    let hold = ACTIVE
        .with_borrow(|active| active.as_ref().map(|active| active.hold.clone()))
        .or_else(|| PAIRS.with_borrow(|pairs| pairs.as_ref().map(|(hold, _)| hold.clone())));
    let now = now_of(context);
    match hold.and_then(|hold| hold.downcast::<Hold<P>>().ok()) {
        Some(hold) => {
            let tap = Tap::new(receiver).register(key.clone(), Some(address(&hold)));
            Receiver::held(now, tap, key.clone(), hold)
        }
        None => Receiver {
            inner: Inner::Plain(Paced::new(
                Tap::new(receiver).register(key.clone(), None),
                now,
            )),
        },
    }
}

/// A receiver of the simulated network behind the hold of a clogged run (see
/// [`wrap`]).
///
/// A held receiver of node `me` queues each message it reads from the network
/// while its origin's sends, `me`'s receives, or the pair of its origin and `me`
/// are held. [`recv`] returns the
/// earliest-read message that is not held, so each origin's messages leave in
/// the order they arrived, and all of them in arrival order once nothing is
/// held. A queued message leaves only as the return value of `recv`, and
/// dropping a `recv` future loses nothing. While the queue drains, `recv`
/// first queues every message the network has ready, held or not at that
/// time, and returns queued messages at the receiver-wide pace below, at most
/// four of them at one instant (half the capacity under a capacity below
/// eight, and one under a capacity below four). Until the next has room it
/// sleeps on the runtime's clock and queues each message as it arrives, held
/// or not at that time, so the queue leaves over successive rounds of polls
/// until it is empty. A plain receiver only forwards.
///
/// A plain receiver, and a held one with an empty queue, pace each origin as
/// one quota-bound connection of the authenticated network delivers: a burst
/// of the origin's share of the receiver's capacity,
/// then one message per quota interval (`INTERVAL`, 1/1,024 s), refilled as the
/// runtime's clock advances, never by a gap alone. The share is the capacity
/// `capacity` reports over the committee size every harness has
/// (`SENDERS`, four), at least one message: one quota burst on a network that
/// retains one peer set. The receiver as a whole delivers at most its
/// capacity at once and then `SENDERS` messages per interval, so a capacity
/// smaller than the senders is never exceeded at one time either. A plain
/// receiver returns the earliest-read message whose origin has room, with no
/// yield, so an origin with room passes ahead of one without, and sleeps on
/// the runtime's clock until the first has room or a message arrives while
/// only messages without room wait. A held receiver queues a message without
/// room instead, not held, so it leaves through the drain above, in arrival
/// order, with every message read from the network as it arrives, judged by
/// the hold at that time and counted for [`drain`]. What the drain returns
/// spends its origin's allowance and the receiver's, but the drain waits only
/// for the receiver's: one origin's queued messages leave at the drain's
/// pace, not at the quota's rate. This removes the pile the
/// simulator makes when an ordered link's latency drops, and several piles in
/// short succession alike; it does not model a bound per identity across
/// several connections.
///
/// [`recv`]: commonware_p2p::Receiver::recv
pub struct Receiver<P: Array, R = simulated::Receiver<P>> {
    inner: Inner<P, R>,
}

/// The two kinds of [`Receiver`].
enum Inner<P: Array, R> {
    Plain(Paced<P, R>),
    Held {
        network: Tap<P, R>,
        queue: Queue<P>,
        pace: Pace<P>,
    },
}

/// The pacing divisor of a receiver's capacity: four senders, the committee of
/// most harnesses that receive through this module. Each origin's burst is the
/// capacity over this count, also in a larger committee (seven nodes), whose
/// origins share it; the receiver's own allowance keeps the total within the
/// capacity whatever the count of origins.
const SENDERS: usize = 4;

/// One message of the quota every harness registers its channels with, 1,024
/// messages per second, rounded down so the pacing never runs slower than a
/// sender may send.
const INTERVAL: Duration = Duration::from_nanos(1_000_000_000 / 1_024);

/// The runtime's clock, as a [`Receiver`] reads it and waits on it for its
/// pacing.
#[derive(Clone)]
struct Now {
    read: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    sleep_until: Arc<dyn Fn(SystemTime) -> BoxFuture<'static, ()> + Send + Sync>,
}

/// The clock of `context`, kept by a [`Receiver`].
fn now_of(context: &deterministic::Context) -> Now {
    let clock = Arc::new(context.child("pace"));
    let sleeper = clock.clone();
    Now {
        read: Arc::new(move || clock.current()),
        sleep_until: Arc::new(move |deadline| sleeper.sleep_until(deadline).boxed()),
    }
}

/// The messages one origin may deliver at once to a receiver of `capacity`.
const fn share(capacity: NonZeroUsize) -> usize {
    let share = capacity.get() / SENDERS;
    if share == 0 { 1 } else { share }
}

/// How far `spent` may run ahead of the clock while an allowance refilled one
/// message per `interval` up to `burst` messages still has room for one more.
fn tolerance(interval: Duration, burst: usize) -> Duration {
    interval.saturating_mul(u32::try_from(burst - 1).unwrap_or(u32::MAX))
}

/// Whether an allowance spent up to `spent`, refilled one message per
/// `interval` up to `burst` messages, has room for one more at `now` (a
/// generic cell rate check: `spent` is the time the allowance is full again).
fn has_room(spent: SystemTime, now: SystemTime, interval: Duration, burst: usize) -> bool {
    now.checked_add(tolerance(interval, burst))
        .is_none_or(|limit| spent <= limit)
}

/// The first instant at which [`has_room`] holds for the same allowance.
fn room_at(spent: SystemTime, interval: Duration, burst: usize) -> SystemTime {
    spent
        .checked_sub(tolerance(interval, burst))
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

/// The most messages a receiver behind a released hold returns from its queue
/// at one instant, under a `capacity` of at least eight.
const DRAIN_BURST: usize = 4;

/// The most messages a receiver behind a released hold returns from its queue
/// at one instant: [`DRAIN_BURST`], and at most half of `capacity` at a
/// capacity of at least two. Each cycle of the runtime polls the receiver's
/// task and its consumer once each, in random order, so the releases of two
/// instants can reach a mailbox of `capacity` between two runs of its
/// consumer; half the capacity each never overflows it. A capacity of one
/// gets one message per instant; it occurs only in unit tests whose receiver
/// has no decoded mailbox behind it: a committee of four to seven peers gets
/// 4,096 to 7,168, and [`capacity`] takes at least two. The receiver-wide
/// allowance refills more than four messages per cycle of the runtime's
/// default clock (1 ms), so a standing backlog leaves four messages per
/// instant, 4,000 messages per second.
fn drain_burst(capacity: NonZeroUsize) -> usize {
    (capacity.get() / 2).clamp(1, DRAIN_BURST)
}

/// The allowances of a [`Receiver`]: one per origin, and one for the receiver
/// as a whole.
struct Pace<P: Array> {
    now: Now,
    /// When each origin's allowance is full again; an origin with a full
    /// allowance has no entry.
    origins: BTreeMap<P, SystemTime>,
    /// When the receiver's allowance is full again.
    total: SystemTime,
}

impl<P: Array> Pace<P> {
    fn new(now: Now) -> Self {
        Self {
            now,
            origins: BTreeMap::new(),
            total: SystemTime::UNIX_EPOCH,
        }
    }

    fn now(&self) -> SystemTime {
        (self.now.read)()
    }

    /// Whether `origin` may deliver one more message at `now` to a receiver
    /// of `capacity`.
    fn allows(&self, origin: &P, capacity: NonZeroUsize, now: SystemTime) -> bool {
        self.origins
            .get(origin)
            .is_none_or(|spent| has_room(*spent, now, INTERVAL, share(capacity)))
            && has_room(self.total, now, INTERVAL / SENDERS as u32, capacity.get())
    }

    /// The first instant at which [`Self::allows`] lets one of `origins`
    /// deliver a message to a receiver of `capacity`, if any is given.
    fn room<'a>(
        &self,
        origins: impl IntoIterator<Item = &'a P>,
        capacity: NonZeroUsize,
    ) -> Option<SystemTime>
    where
        P: 'a,
    {
        let total = room_at(self.total, INTERVAL / SENDERS as u32, capacity.get());
        origins
            .into_iter()
            .map(|origin| {
                self.origins.get(origin).map_or(total, |spent| {
                    room_at(*spent, INTERVAL, share(capacity)).max(total)
                })
            })
            .min()
    }

    /// The first instant at which the receiver's allowance has room for one
    /// more message of a drain at `capacity`: the same allowance, with
    /// [`drain_burst`] as its burst. A drain waits for no origin's allowance.
    fn drain_room(&self, capacity: NonZeroUsize) -> SystemTime {
        room_at(self.total, INTERVAL / SENDERS as u32, drain_burst(capacity))
    }

    /// Spends one message of `origin`'s allowance and of the receiver's.
    fn spend(&mut self, origin: &P, now: SystemTime) {
        self.origins.retain(|_, spent| *spent > now);
        let spent = self.origins.entry(origin.clone()).or_insert(now);
        *spent = (*spent).max(now) + INTERVAL;
        self.total = self.total.max(now) + INTERVAL / SENDERS as u32;
    }
}

/// The network side of a plain [`Receiver`], paced by its [`Pace`].
///
/// It moves every message the network has ready into its queue and returns
/// the earliest-read one whose origin has room, with no yield. While only
/// messages without room wait, it sleeps on the runtime's clock until the
/// first of them has room, or until a message arrives, which may come from
/// an origin with room. It never wakes its own task: the clock or the
/// network does, once. A message leaves only as the return value of `recv`,
/// so a dropped future loses nothing. Under [`unpaced`] it returns the
/// earliest-read message with no pacing, and reads the network the same way.
struct Paced<P: Array, R> {
    inner: Tap<P, R>,
    /// Messages taken from `inner` and not yet returned, by origin, each with
    /// its read number.
    queue: BTreeMap<P, VecDeque<(u64, IoBuf)>>,
    pace: Pace<P>,
    /// Where it shows [`drain`] what it took and has not returned.
    kept: Arc<Kept<P>>,
}

impl<P: Array, R> Paced<P, R> {
    fn new(inner: Tap<P, R>, now: Now) -> Self {
        Self {
            kept: inner.kept(),
            inner,
            queue: BTreeMap::new(),
            pace: Pace::new(now),
        }
    }
}

impl<P: Array, R: commonware_p2p::Receiver<Name = P>> Paced<P, R> {
    /// Queues every message `inner` has ready now. Nothing is awaited.
    fn catch_up(&mut self) {
        while let Some(Ok((at, (origin, payload)))) = self.inner.try_take() {
            self.enqueue(at, origin, payload);
        }
    }

    fn enqueue(&mut self, at: u64, origin: P, payload: IoBuf) {
        push_back(&mut self.queue, &origin, at, payload);
        self.kept.show(&self.queue, &origin);
    }

    /// The earliest-read queued message whose origin has room, which it
    /// spends, or of any origin with `all`.
    fn pop(&mut self, all: bool) -> Option<Message<P>> {
        let capacity = self.inner.capacity();
        let now = self.pace.now();
        let pace = &self.pace;
        let origin = self
            .queue
            .iter()
            .filter(|(origin, _)| all || pace.allows(origin, capacity, now))
            .filter_map(|(origin, queue)| queue.front().map(|(at, _)| (*at, origin)))
            .min()
            .map(|(_, origin)| origin.clone())?;
        let queue = self.queue.get_mut(&origin)?;
        let (_, payload) = queue.pop_front()?;
        if queue.is_empty() {
            self.queue.remove(&origin);
        }
        if !all {
            self.pace.spend(&origin, now);
        }
        self.kept.show(&self.queue, &origin);
        Some((origin, payload))
    }
}

impl<P: Array, R: commonware_p2p::Receiver<Name = P>> commonware_p2p::Receiver for Paced<P, R> {
    type Error = R::Error;
    type Name = P;

    async fn recv(&mut self) -> Result<Message<P>, R::Error> {
        loop {
            self.catch_up();
            let paced = paced();
            if let Some(message) = self.pop(!paced) {
                return Ok(message);
            }
            if self.queue.is_empty() {
                // Queued in the poll that reads it, so a dropped future
                // loses nothing.
                let (at, (origin, payload)) = self.inner.take().await?;
                self.enqueue(at, origin, payload);
                continue;
            }
            // Only messages without room wait. Waking the task here instead
            // would add a wake per waiting receiver to every poll of a task
            // that polls several, and the deterministic runtime polls a task
            // once per wake. Nothing is taken before the await, so a dropped
            // future loses nothing.
            let deadline = self
                .pace
                .room(self.queue.keys(), self.inner.capacity())
                .expect("a queued message");
            let mut room = (self.pace.now.sleep_until)(deadline);
            let arrival = select! {
                message = self.inner.take() => Some(message),
                _ = &mut room => None,
            };
            match arrival {
                Some(Ok((at, (origin, payload)))) => self.enqueue(at, origin, payload),
                // A closed network leaves the queue to the clock.
                Some(Err(_)) => room.await,
                None => {}
            }
        }
    }

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }
}

/// Queues `payload` from `origin`, read with number `at`, behind the earlier
/// messages of `origin` in `queue`.
fn push_back<P: Array>(
    queue: &mut BTreeMap<P, VecDeque<(u64, IoBuf)>>,
    origin: &P,
    at: u64,
    payload: IoBuf,
) {
    match queue.get_mut(origin) {
        Some(queue) => queue.push_back((at, payload)),
        None => {
            queue.insert(origin.clone(), VecDeque::from([(at, payload)]));
        }
    }
}

impl<P: Array, R: fmt::Debug> fmt::Debug for Paced<P, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Paced")
            .field("inner", &self.inner)
            .field(
                "queued",
                &self.queue.values().map(VecDeque::len).sum::<usize>(),
            )
            .finish()
    }
}

/// The queue of a held [`Receiver`].
struct Queue<P: Array> {
    me: P,
    hold: Arc<Hold<P>>,
    wake: mpsc::UnboundedReceiver<()>,
    /// Queued messages by origin, each with its read number.
    queue: BTreeMap<P, VecDeque<(u64, IoBuf)>>,
    len: usize,
    /// Where it shows [`drain`] what it queued.
    kept: Arc<Kept<P>>,
}

impl<P: Array> Queue<P> {
    fn new(me: P, hold: Arc<Hold<P>>, kept: Arc<Kept<P>>) -> Self {
        Self {
            wake: hold.waker(),
            me,
            hold,
            queue: BTreeMap::new(),
            len: 0,
            kept,
        }
    }

    /// The origin of the earliest-read queued message whose origin is not
    /// held.
    fn ready(&self) -> Option<P> {
        if self.len == 0 {
            return None;
        }
        let state = self.hold.state.lock();
        if state.receive.contains(&self.me) {
            return None;
        }
        self.queue
            .iter()
            .filter(|(origin, _)| !Hold::holds(&state, origin, &self.me))
            .filter_map(|(origin, queue)| queue.front().map(|(at, _)| (*at, origin)))
            .min()
            .map(|(_, origin)| origin.clone())
    }

    /// The earliest-read queued message whose origin is not held.
    fn pop(&mut self) -> Option<Message<P>> {
        let origin = self.ready()?;
        let queue = self.queue.get_mut(&origin)?;
        let (_, payload) = queue.pop_front()?;
        if queue.is_empty() {
            self.queue.remove(&origin);
        }
        self.len -= 1;
        self.hold.count(&self.me, -1);
        self.kept.show(&self.queue, &origin);
        Some((origin, payload))
    }

    /// Queues `message`, read with number `at`, or gives it back when nothing
    /// is queued, it is not held and `pace` allows it at `capacity` (any
    /// origin under [`unpaced`]).
    fn push(
        &mut self,
        (at, (origin, payload)): (u64, Message<P>),
        pace: &mut Pace<P>,
        capacity: NonZeroUsize,
    ) -> Option<Message<P>> {
        let held = Hold::holds(&self.hold.state.lock(), &origin, &self.me);
        if !held && self.len == 0 {
            if !paced() {
                return Some((origin, payload));
            }
            let now = pace.now();
            if pace.allows(&origin, capacity, now) {
                pace.spend(&origin, now);
                return Some((origin, payload));
            }
        }
        self.enqueue(at, origin, payload, held);
        None
    }

    /// Queues every message `network` has ready now, each held or not by the
    /// hold at this time. Nothing is awaited, so a dropped future loses
    /// nothing.
    fn catch_up<R: commonware_p2p::Receiver<Name = P>>(&mut self, network: &Tap<P, R>) {
        while let Some(Ok(message)) = network.try_take() {
            self.read(message);
        }
    }

    /// Queues `message`, read with number `at`, held or not by the hold at
    /// this time.
    fn read(&mut self, (at, (origin, payload)): (u64, Message<P>)) {
        let held = Hold::holds(&self.hold.state.lock(), &origin, &self.me);
        self.enqueue(at, origin, payload, held);
    }

    fn enqueue(&mut self, at: u64, origin: P, payload: IoBuf, held: bool) {
        if held {
            HELD.set(HELD.get() + 1);
        }
        push_back(&mut self.queue, &origin, at, payload);
        self.len += 1;
        self.hold.count(&self.me, 1);
        self.kept.show(&self.queue, &origin);
    }
}

impl<P: Array> Drop for Queue<P> {
    /// A dropped receiver's queued messages are gone, so they no longer count
    /// for [`drain`].
    fn drop(&mut self) {
        if self.len > 0 {
            self.hold
                .count(&self.me, -isize::try_from(self.len).expect("queue length"));
        }
    }
}

impl<P: Array, R> Receiver<P, R> {
    /// A receiver that only forwards `inner`, paced per origin by the clock of
    /// `context`.
    pub fn plain(context: &deterministic::Context, inner: R) -> Self {
        Self::plain_with(now_of(context), inner)
    }

    fn plain_with(now: Now, inner: R) -> Self {
        Self {
            inner: Inner::Plain(Paced::new(Tap::new(inner), now)),
        }
    }

    fn held(now: Now, network: Tap<P, R>, me: P, hold: Arc<Hold<P>>) -> Self {
        Self {
            inner: Inner::Held {
                queue: Queue::new(me, hold, network.kept()),
                network,
                pace: Pace::new(now),
            },
        }
    }
}

impl<P: Array> Receiver<P> {
    /// Splits the receiver as [`simulated::Receiver::split_with`] does, with
    /// the same context and router, and puts both halves behind the same hold
    /// with the same node key and clock, each half with its own allowances. A
    /// plain receiver gives plain halves.
    ///
    /// Split before the first `recv`, while no [`drain`] waits on this
    /// thread: a receiver must have an empty queue, and a waiting drain would
    /// lose track of the messages its tap holds.
    ///
    /// # Panics
    ///
    /// Panics while a [`drain`] waits on this thread.
    pub fn split_with<E: Spawner, R: SplitRouter<P>>(self, context: E, router: R) -> (Self, Self) {
        assert_eq!(DRAINS.get(), 0, "a receiver is split while a drain waits");
        match self.inner {
            Inner::Plain(paced) => {
                debug_assert!(
                    paced.queue.is_empty(),
                    "a receiver is split before its first recv"
                );
                let now = paced.pace.now;
                let (primary, secondary) = paced.inner.split_with(context, router);
                let half = |inner| Self {
                    inner: Inner::Plain(Paced::new(inner, now.clone())),
                };
                (half(primary), half(secondary))
            }
            Inner::Held {
                network,
                queue,
                pace,
            } => {
                debug_assert_eq!(
                    queue.len, 0,
                    "a held receiver is split before its first recv"
                );
                let (me, hold) = (queue.me.clone(), queue.hold.clone());
                let (primary, secondary) = network.split_with(context, router);
                (
                    Self::held(pace.now.clone(), primary, me.clone(), hold.clone()),
                    Self::held(pace.now, secondary, me, hold),
                )
            }
        }
    }
}

impl<P, R> commonware_p2p::Receiver for Receiver<P, R>
where
    P: Array,
    R: commonware_p2p::Receiver<Name = P, Error = Error>,
{
    type Error = Error;
    type Name = P;

    async fn recv(&mut self) -> Result<Message<P>, Error> {
        let capacity = self.capacity();
        let (network, queue, pace) = match &mut self.inner {
            Inner::Plain(paced) => return paced.recv().await,
            Inner::Held {
                network,
                queue,
                pace,
            } => (network, queue, pace),
        };
        loop {
            if STALL_RELEASED.get() {
                return future::pending().await;
            }
            if queue.ready().is_some() {
                // A release frees the whole backlog at once. The queue leaves
                // at the receiver-wide pace, at most `drain_burst` messages at
                // one instant, so the consumer's downstream tasks run between
                // instants, as they do between network deliveries; a bounded
                // mailbox behind this receiver would otherwise overflow. What
                // the network delivered joins the queue first, and while the
                // receiver waits for room it queues each message as it
                // arrives, judged by the hold then: it leaves paced and in
                // arrival order too, and the network's receiver, which has no
                // bound, never piles up behind a drain. The wait sleeps on the
                // runtime's clock and never wakes this task, so a task polled
                // once per wake for several wakes reads no faster. A message
                // is queued in the poll that reads it, so a dropped future
                // loses nothing.
                if paced() {
                    queue.catch_up(network);
                    let room = pace.drain_room(capacity);
                    if pace.now() < room {
                        let mut room = (pace.now.sleep_until)(room);
                        let arrival = select! {
                            message = network.take() => Some(message),
                            _ = &mut room => None,
                        };
                        match arrival {
                            Some(Ok(message)) => queue.read(message),
                            // A closed network leaves the queue to the clock.
                            Some(Err(_)) => room.await,
                            None => {}
                        }
                        continue;
                    }
                }
                if let Some((origin, payload)) = queue.pop() {
                    if paced() {
                        let now = pace.now();
                        pace.spend(&origin, now);
                    }
                    return Ok((origin, payload));
                }
                continue;
            }
            // The message is queued in the poll that reads it, so a dropped
            // future loses nothing.
            let message = match network.try_take() {
                Some(message) => message,
                None => {
                    let message = select! {
                        message = network.take() => Some(message),
                        _ = queue.wake.recv() => None,
                    };
                    let Some(message) = message else {
                        continue;
                    };
                    message
                }
            };
            let message = message?;
            // Under `stalled` a release frees nothing, also when a message
            // arrives in the poll that sees the release: it stays queued.
            if STALL_RELEASED.get() {
                queue.read(message);
                continue;
            }
            if let Some(message) = queue.push(message, pace, capacity) {
                return Ok(message);
            }
        }
    }

    fn capacity(&self) -> NonZeroUsize {
        match &self.inner {
            Inner::Plain(paced) => paced.capacity(),
            Inner::Held { network, .. } => CAPACITY.get().unwrap_or_else(|| network.capacity()),
        }
    }
}

impl<P: Array, R: fmt::Debug> fmt::Debug for Receiver<P, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            Inner::Plain(paced) => f.debug_struct("Receiver").field("inner", paced).finish(),
            Inner::Held { network, queue, .. } => f
                .debug_struct("Receiver")
                .field("inner", network)
                .field("node", &queue.me)
                .field("queued", &queue.len)
                .finish(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        CertifyChoice, FuzzInput, N4F1C3, ReporterWiring, block_relay, ingress, setup_network,
        simplex::{Simplex as _, SimplexCertificateMock},
        spawn_filtered_honest_validator,
        utils::{Action, Partition, link_peers},
    };
    use commonware_codec::Encode as _;
    use commonware_consensus::Monitor as _;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_p2p::{
        Manager as _, Provider as _, Receiver as _, Recipients, Sender as _,
        simulated::{Config, Link, Network, Sender, SplitTarget},
        utils::{codec::WrappedBackgroundReceiver, mocks::NoopBlocker},
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{Quota, Runner as _, reschedule};
    use commonware_utils::{NZU32, NZUsize, ordered::Set, probability};
    use rand::Rng as _;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    const PEERS: usize = 4;
    const CHANNEL: u64 = 0;
    const MAX_MESSAGE: u32 = 1024;
    const QUOTA: Quota = Quota::per_second(NZU32!(1_024));
    const IDLE: Duration = Duration::from_secs(1);
    const SECOND: Duration = Duration::from_secs(1);
    const LINK: Link = Link {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(1),
        success_rate: probability!(1.0),
    };

    type Key = ed25519::PublicKey;

    fn keys(count: usize) -> Vec<Key> {
        (0..count as u64)
            .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
            .collect()
    }

    struct World {
        context: deterministic::Context,
        peers: Vec<Key>,
        senders: Vec<Sender<Key, deterministic::Context>>,
        receivers: Vec<Receiver<Key>>,
        origin: SystemTime,
    }

    impl World {
        /// Four peers linked by `link`, with one channel each. It attaches the
        /// armed plan, then registers every receiver through [`wrap`];
        /// [`Self::now`] counts from the attach.
        async fn new(context: deterministic::Context, link: Link) -> Self {
            Self::with(context, link, attach).await
        }

        /// [`Self::new`] with `setup` in place of [`attach`].
        async fn with(
            context: deterministic::Context,
            link: Link,
            setup: impl FnOnce(&deterministic::Context, &[Key]),
        ) -> Self {
            let peers = keys(PEERS);
            let (network, mut oracle) = Network::new_with_peers(
                context.child("network"),
                Config {
                    max_size: MAX_MESSAGE,
                    max_peers_per_set: NZUsize!(PEERS),
                    disconnect_on_block: false,
                    tracked_peer_sets: NZUsize!(1),
                },
                peers.clone(),
            )
            .await;
            network.start();
            let origin = context.current();
            setup(&context, &peers);
            let mut senders = Vec::new();
            let mut receivers = Vec::new();
            for peer in &peers {
                let (sender, receiver) = oracle
                    .control(peer.clone())
                    .register(CHANNEL, QUOTA)
                    .await
                    .unwrap();
                senders.push(sender);
                receivers.push(wrap(&context, peer, receiver));
            }
            link_peers(&mut oracle, &peers, Action::Link(link), None).await;
            Self {
                origin,
                context,
                peers,
                senders,
                receivers,
            }
        }

        fn send(&mut self, from: usize, to: usize, message: &[u8]) {
            let sent = self.senders[from].send(
                Recipients::One(self.peers[to].clone()),
                message.to_vec(),
                false,
            );
            assert_eq!(sent, vec![self.peers[to].clone()]);
        }

        async fn sleep_to(&self, at: Duration) {
            self.context.sleep_until(self.origin + at).await;
        }

        fn now(&self) -> Duration {
            self.context.current().duration_since(self.origin).unwrap()
        }

        /// The next message at `to` before `deadline`, as sender index and bytes.
        async fn recv_until(&mut self, to: usize, deadline: Duration) -> Option<(usize, Vec<u8>)> {
            let Self {
                context,
                peers,
                receivers,
                origin,
                ..
            } = self;
            recv_on(context, peers, &mut receivers[to], *origin + deadline).await
        }

        async fn recv(&mut self, to: usize) -> Option<(usize, Vec<u8>)> {
            let deadline = self.now() + IDLE;
            self.recv_until(to, deadline).await
        }
    }

    /// The next message of `receiver` before `deadline`, as sender index and
    /// bytes.
    async fn recv_on(
        context: &deterministic::Context,
        peers: &[Key],
        receiver: &mut Receiver<Key>,
        deadline: SystemTime,
    ) -> Option<(usize, Vec<u8>)> {
        select! {
            message = receiver.recv() => {
                let (from, message) = message.unwrap();
                let from = peers.iter().position(|peer| *peer == from).unwrap();
                Some((from, message.as_ref().to_vec()))
            },
            _ = context.sleep_until(deadline) => None,
        }
    }

    /// Runtime steps between a scheduled time and the change made at it.
    const SLACK: Duration = Duration::from_millis(20);

    /// How long before a release a test stops waiting for a held message: held
    /// messages arrive at the release itself, with no link delay.
    const EARLY: Duration = Duration::from_millis(10);

    fn near(actual: Duration, expected: Duration) -> bool {
        actual >= expected && actual <= expected + SLACK
    }

    /// Asserts that [`log`] holds `expected`, each change made at most [`SLACK`]
    /// after its time.
    fn assert_log(expected: &[HoldCall]) {
        let log = log();
        assert_eq!(log.len(), expected.len(), "{log:?}");
        for (call, want) in log.iter().zip(expected) {
            assert!(near(call.0, want.0), "{log:?}");
            assert_eq!(
                (call.1, call.2, call.3),
                (want.1, want.2, want.3),
                "{log:?}"
            );
        }
    }

    fn clog(node: u8, dir: Dir, start: u64, length: u64) -> Clog {
        Clog {
            node,
            dir,
            start: SECOND * start as u32,
            length: SECOND * length as u32,
        }
    }

    /// Runs `f` on a fresh world with links `link` and `plan` armed.
    fn armed_on<F, Fut>(plan: ClogPlan, link: Link, f: F)
    where
        F: FnOnce(World) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Clogged { inner: (), plan }.run(|()| {
            deterministic::Runner::seeded(1).start(|context| async move {
                f(World::new(context, link).await).await;
            });
        });
    }

    /// Runs `f` on a fresh world with `plan` armed.
    fn armed<F, Fut>(plan: ClogPlan, f: F)
    where
        F: FnOnce(World) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        armed_on(plan, LINK, f);
    }

    /// The clogs and the pair holds of a gray failure and of a rollback share
    /// one hold: a pair both pair holds hold stays held until both release it,
    /// one releasing its pairs keeps the other's and the clogs, and
    /// [`release_all`] lifts the clogs and every pair. A pair hold that holds a
    /// pair again after the release holds it.
    #[test]
    fn clogs_and_pair_holds_share_one_hold() {
        use crate::{
            gray_failure::{self, Direction, GrayFailurePlan, GrayKind, Pattern, StartTrigger},
            rollback::{self, RollbackPlan},
        };
        let gray = GrayFailurePlan {
            nodes: PEERS,
            victim: 2,
            kind: GrayKind::Hold,
            direction: Direction::Inbound,
            peer_mask: 1,
            start: StartTrigger::Genesis,
            pattern: Pattern::Continuous,
        };
        let rollback = RollbackPlan {
            nodes: PEERS,
            term_offset: 1,
            peer: 0,
            cut: false,
            isolate_peer: false,
            crash: true,
            stage_delay: Duration::ZERO,
            down: Duration::ZERO,
        };
        let plan = ClogPlan::new(vec![clog(3, Dir::Receive, 0, 2)]);
        gray_failure::run(gray, || {
            rollback::run(rollback, || {
                Clogged { inner: (), plan }.run(|()| {
                    deterministic::Runner::seeded(1).start(|context| async move {
                        let mut world = World::with(context, LINK, |context, peers| {
                            attach(context, peers);
                            gray_failure::attach::<Key>();
                            rollback::attach::<Key>();
                        })
                        .await;
                        let gray = gray_failure::pair_hold::<Key>().expect("a gray pair hold");
                        let rollback = rollback::pair_hold::<Key>().expect("a rollback pair hold");
                        let peers = world.peers.clone();
                        let pair = |origin: usize, receiver: usize| {
                            (peers[origin].clone(), peers[receiver].clone())
                        };
                        gray.hold_only([pair(0, 1), pair(0, 2)]);
                        rollback.hold_only([pair(0, 2), pair(1, 2)]);
                        world.sleep_to(SECOND / 4).await;
                        world.send(0, 1, b"a");
                        world.send(0, 2, b"b");
                        world.send(1, 2, b"c");
                        world.send(0, 3, b"d");
                        for to in 1..PEERS {
                            assert_eq!(world.recv_until(to, SECOND / 2).await, None);
                        }

                        // The gray failure releases its pairs: 0 -> 1 opens,
                        // and the rollback still holds 0 -> 2.
                        gray.release();
                        assert_eq!(world.recv(1).await, Some((0, b"a".to_vec())));
                        // The rollback keeps 0 -> 2 and releases 1 -> 2.
                        rollback.hold_only([pair(0, 2)]);
                        assert_eq!(world.recv(2).await, Some((1, b"c".to_vec())));
                        let quiet = world.now() + SECOND / 4;
                        assert_eq!(world.recv_until(2, quiet).await, None);
                        assert_eq!(world.recv_until(3, quiet).await, None);
                        assert_eq!(gray.held(), vec![pair(0, 2)]);

                        // The release lifts the clog on 3 and the last pair.
                        release_all().await;
                        assert_eq!(world.recv(2).await, Some((0, b"b".to_vec())));
                        assert_eq!(world.recv(3).await, Some((0, b"d".to_vec())));
                        assert!(gray.held().is_empty());

                        // A pair hold holds again after the release.
                        gray.hold_only([pair(0, 1)]);
                        world.send(0, 1, b"e");
                        let quiet = world.now() + SECOND / 2;
                        assert_eq!(world.recv_until(1, quiet).await, None);
                        gray.release();
                        assert_eq!(world.recv(1).await, Some((0, b"e".to_vec())));
                    });
                })
            })
        });
    }

    /// `draw_some` gives every non-empty input a plan, both kinds among them,
    /// and the empty input none; `draw` still gives half the inputs none.
    #[test]
    fn draw_some_always_clogs_a_non_empty_input() {
        assert!(ClogPlan::draw_some(&[]).is_empty());
        let (mut swizzles, mut empty_draws) = (0, 0);
        for seed in 0u16..1024 {
            let data = seed.to_le_bytes();
            let plan = ClogPlan::draw_some(&data);
            assert!(!plan.is_empty(), "seed {seed}");
            assert_eq!(plan, ClogPlan::draw_some(&data));
            let nodes: BTreeSet<u8> = plan.clogs().iter().map(|clog| clog.node).collect();
            swizzles += usize::from(nodes.len() > 1 && plan.clogs().len() == nodes.len());
            empty_draws += usize::from(ClogPlan::draw(&data).is_empty());
        }
        assert!(swizzles > 0);
        assert!((400..=624).contains(&empty_draws), "{empty_draws}");
    }

    /// A fitted plan keeps its clogs' nodes, directions and order, ends each
    /// by its window and records the window, so a second fit into the same
    /// window changes nothing. Its whole window changes nothing, and an empty
    /// one removes the clogs.
    #[test]
    fn a_fitted_plan_ends_by_its_window_and_fits_once() {
        let ms = Duration::from_millis;
        for seed in 0u16..512 {
            let plan = Clogged::<()>::plan_of(&seed.to_le_bytes().repeat(8));
            for window in [
                Duration::from_micros(500),
                ms(1),
                ms(999),
                SECOND,
                SECOND * 5,
            ] {
                let mut fitted = plan.clone();
                fitted.fit(window);
                assert_eq!(fitted.window(), window, "seed {seed}");
                assert_eq!(fitted.clogs().len(), plan.clogs().len(), "seed {seed}");
                for (fitted, drawn) in fitted.clogs().iter().zip(plan.clogs()) {
                    assert_eq!((fitted.node, fitted.dir), (drawn.node, drawn.dir));
                    assert!(!fitted.length.is_zero() && fitted.end() <= window);
                }
                let mut again = fitted.clone();
                again.fit(window);
                assert_eq!(again, fitted, "seed {seed}");
            }
            let mut whole = plan.clone();
            whole.fit(CLOG_WINDOW);
            assert_eq!(whole, plan);
            let mut empty = plan.clone();
            empty.fit(Duration::ZERO);
            assert!(empty.is_empty());
        }
    }

    /// A prepared run wraps its receivers but holds nothing until [`start`],
    /// which fits the plan into its window and applies it from then on: here
    /// a send clog of 0 to 10 s and a receive clog of 15 to 30 s, fitted into
    /// 3 s, hold 0 to 1 s and 1.5 to 3 s after the start.
    #[test]
    fn a_prepared_plan_holds_from_its_start_within_its_window() {
        let plan = ClogPlan::new(vec![
            clog(1, Dir::Send, 0, 10),
            clog(1, Dir::Receive, 15, 15),
        ]);
        Clogged { inner: (), plan }.run(|()| {
            deterministic::Runner::seeded(1).start(|context| async move {
                let mut world = World::with(context, LINK, |_, peers| prepare(peers)).await;
                assert!(clogged_run());
                world.send(1, 0, b"before");
                assert_eq!(world.recv(0).await, Some((1, b"before".to_vec())));
                world.sleep_to(SECOND * 2).await;
                assert!(log().is_empty());

                start(
                    &world.context,
                    &world.peers,
                    world.context.current(),
                    SECOND * 3,
                );
                world.send(1, 0, b"held");
                assert_eq!(world.recv_until(0, SECOND * 3 - EARLY).await, None);
                assert_eq!(world.recv(0).await, Some((1, b"held".to_vec())));
                assert!(world.now() >= SECOND * 3);
                settle().await;
                assert!(near(world.now(), SECOND * 5));
                let ms = Duration::from_millis;
                assert_log(&[
                    (Duration::ZERO, 1, true, false),
                    (SECOND, 1, false, false),
                    (ms(1_500), 1, false, true),
                    (SECOND * 3, 1, false, false),
                ]);
                assert_eq!(held_messages(), 1);
            });
        });
    }

    /// [`start`] counts the plan from the onset it is given, not from its
    /// call: a run that sets up other faults first still ends every clog by
    /// the onset plus the window. Here the onset is at 2 s and the call at
    /// 2.5 s, and a receive clog over the whole clog window, fitted into 3 s,
    /// holds until 5 s.
    #[test]
    fn a_started_plan_counts_from_its_onset() {
        let plan = ClogPlan::new(vec![clog(0, Dir::Receive, 0, 30)]);
        Clogged { inner: (), plan }.run(|()| {
            deterministic::Runner::seeded(1).start(|context| async move {
                let mut world = World::with(context, LINK, |_, peers| prepare(peers)).await;
                world.sleep_to(SECOND * 2).await;
                let onset = world.context.current();
                world.sleep_to(SECOND * 5 / 2).await;
                start(&world.context, &world.peers, onset, SECOND * 3);
                assert_eq!(log_origin(), Some(onset));
                world.send(1, 0, b"held");
                assert_eq!(world.recv_until(0, SECOND * 5 - EARLY).await, None);
                assert_eq!(world.recv(0).await, Some((1, b"held".to_vec())));
                assert!(world.now() < SECOND * 5 + Duration::from_millis(100));
            });
        });
    }

    /// Without an armed plan, [`prepare`] creates no hold and [`start`]
    /// nothing: receivers only forward and the run is not clogged.
    #[test]
    fn an_unarmed_prepare_and_start_change_nothing() {
        deterministic::Runner::seeded(1).start(|context| async move {
            let mut world = World::with(context, LINK, |_, peers| prepare(peers)).await;
            start(
                &world.context,
                &world.peers,
                world.context.current(),
                SECOND,
            );
            assert!(!clogged_run());
            world.send(1, 0, b"plain");
            assert_eq!(world.recv(0).await, Some((1, b"plain".to_vec())));
            assert!(log().is_empty());
        });
    }

    /// [`drain`] after a release waits until each listed node has read what
    /// its receivers queued: node 0 reads its three held messages and the wait
    /// ends. Planted: node 1 reads nothing, so a wait on it ends at its bound,
    /// until its receiver is dropped. A run whose release freed no hold has
    /// nothing to wait for.
    #[test]
    fn drain_waits_until_each_node_reads_what_its_release_freed() {
        let plan = ClogPlan::new(vec![
            clog(0, Dir::Receive, 0, 2),
            clog(1, Dir::Receive, 0, 2),
        ]);
        armed(plan, |mut world| async move {
            world.sleep_to(SECOND / 2).await;
            for message in [b"a", b"b", b"c"] {
                world.send(2, 0, message);
            }
            world.send(2, 1, b"d");
            // A consumer reads while its receives are held: what it reads is
            // queued.
            assert_eq!(world.recv_until(0, SECOND - EARLY).await, None);
            assert_eq!(world.recv_until(1, SECOND - EARLY).await, None);
            world.sleep_to(SECOND).await;
            release_all().await;
            let context = world.context.child("drain");
            let (zero, one) = (world.peers[0].clone(), world.peers[1].clone());

            let started = world.now();
            assert!(!super::drain(&context, std::slice::from_ref(&one), SECOND).await);
            assert!(world.now() >= started + SECOND);

            let (drained, read) = futures::join!(
                super::drain(&context, std::slice::from_ref(&zero), SECOND * 10),
                async {
                    let mut read = Vec::new();
                    for _ in 0..3 {
                        read.push(world.recv(0).await.unwrap().1);
                    }
                    read
                }
            );
            assert!(drained);
            assert_eq!(read, [b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);

            drop(world.receivers.remove(1));
            assert_eq!(
                super::drain(&context, &[zero.clone(), one], SECOND).now_or_never(),
                Some(true)
            );
            release_all().await;
            assert_eq!(
                super::drain(&context, &[zero], SECOND).now_or_never(),
                Some(true)
            );
        });
    }

    /// [`drain`] waits until each listed node has returned every message the
    /// network had delivered to it when it was called, read or not, and no
    /// longer, with and without bursts: node 0 returns one message of its
    /// backlog and node 1 none, and each wait ends with the last message
    /// delivered before the call, while what arrives after the call still
    /// waits. Planted: node 1 reads nothing, so the network's receiver keeps
    /// its messages and a wait on it ends at its bound. A dropped receiver and
    /// a node with no receiver have nothing to wait for.
    #[test]
    fn drain_waits_until_each_receiver_returns_what_the_network_delivered() {
        const BACKLOG: u8 = 16;
        for burst in [false, true] {
            with_burst_release(burst, || {
                deterministic::Runner::default().start(|context| async move {
                    let keys = keys(3);
                    let origin = keys[2].clone();
                    let mut nodes = Vec::new();
                    for key in &keys[..2] {
                        let (feed, rx) = mpsc::unbounded_channel();
                        for seq in 0..BACKLOG {
                            feed.send((origin.clone(), IoBuf::from(vec![seq]))).unwrap();
                        }
                        nodes.push((
                            key.clone(),
                            feed,
                            wrap_any(&context, key, Feed(rx, NZUsize!(1))),
                        ));
                    }
                    let read =
                        |message: Result<Message<Key>, Error>| message.unwrap().1.as_ref()[0];
                    assert_eq!(read(nodes[0].2.recv().await), 0);

                    let one = std::slice::from_ref(&nodes[1].0);
                    let started = context.current();
                    assert!(!super::drain(&context, one, SECOND).await);
                    assert!(context.current() >= started + SECOND);

                    for (node, feed, mut receiver) in nodes.drain(..) {
                        let first = u8::from(node == keys[0]);
                        let ((drained, drained_at), read_at) = futures::join!(
                            async {
                                let nodes = std::slice::from_ref(&node);
                                let drained = super::drain(&context, nodes, SECOND * 10).await;
                                (drained, context.current())
                            },
                            async {
                                for seq in BACKLOG..2 * BACKLOG {
                                    feed.send((origin.clone(), IoBuf::from(vec![seq]))).unwrap();
                                }
                                for seq in first..BACKLOG {
                                    assert_eq!(read(receiver.recv().await), seq);
                                }
                                context.current()
                            }
                        );
                        assert!(drained);
                        assert!(drained_at >= read_at && drained_at <= read_at + DRAIN_POLL);
                    }
                    assert_eq!(
                        super::drain(&context, &keys, SECOND).now_or_never(),
                        Some(true)
                    );
                });
            });
        }
    }

    /// A [`drain`] that reads a receiver while its consumer waits on the
    /// network leaves that wait its wake-up: a message delivered after the
    /// drain still reaches the consumer, plain or behind a released hold.
    #[test]
    fn a_drain_keeps_a_waiting_receivers_wake() {
        for held in [false, true] {
            deterministic::Runner::default().start(|context| async move {
                let keys = keys(2);
                let (node, origin) = (keys[0].clone(), keys[1].clone());
                let hold: Arc<dyn Any + Send + Sync> = Arc::new(Hold::<Key>::new());
                if held {
                    RELEASED.set(Some(hold.clone()));
                    PAIRS.set(Some((hold, lift_any::<Key>)));
                }
                let (feed, rx) = mpsc::unbounded_channel();
                let mut receiver = wrap_any(&context, &node, Feed(rx, NZUsize!(1)));
                PAIRS.set(None);
                let (got, got_rx) = oneshot::channel();
                context.child("consumer").spawn(move |_| async move {
                    let message = receiver.recv().await.unwrap();
                    got.send_lossy(message.1.as_ref()[0]);
                    drop(receiver);
                });
                // The consumer waits on the network by now.
                context.sleep(Duration::from_millis(100)).await;
                let nodes = std::slice::from_ref(&node);
                assert_eq!(
                    super::drain(&context, nodes, SECOND).now_or_never(),
                    Some(true)
                );
                feed.send((origin, IoBuf::from(vec![7]))).unwrap();
                select! {
                    message = got_rx => assert_eq!(message.unwrap(), 7),
                    _ = context.sleep(SECOND) => panic!("the consumer never woke"),
                }
                RELEASED.set(None);
            });
        }
    }

    /// The base of the limit of the drains below, as at a heal.
    const DRAIN_BASE: Duration = Duration::from_secs(10);

    /// Messages each of two origins has queued at a plain receiver when a
    /// drain starts, as many as a lifted ingress limit leaves at the heal of
    /// a run flooded by two Byzantine nodes.
    const FLOODED_BACKLOG: u32 = 16_000;

    /// Messages a receiver behind a released hold has queued when a drain
    /// starts: more than it returns in [`DRAIN_BASE`] at four messages per
    /// cycle, 4,000 per second.
    const HELD_BACKLOG: u32 = 48_000;

    /// [`release_time`]: a plain receiver with at most `SENDERS` origins needs
    /// its largest origin backlog at one message per `INTERVAL`, and with more
    /// also the other origins' messages at `SENDERS` per `INTERVAL`; a
    /// receiver behind a released hold needs its whole backlog at one message
    /// per cycle; an empty backlog needs no time.
    #[test]
    fn release_time_follows_each_receivers_pace() {
        let cycle = Duration::from_millis(1);
        for held in [false, true] {
            assert_eq!(release_time(&[], held, cycle), Duration::ZERO);
        }
        assert_eq!(
            release_time(&[16_096, 16_305], false, cycle),
            INTERVAL * 16_305
        );
        assert_eq!(release_time(&[100; 4], false, cycle), INTERVAL * 100);
        assert_eq!(
            release_time(&[100; 8], false, cycle),
            INTERVAL * 100 + INTERVAL / SENDERS as u32 * 700
        );
        assert_eq!(release_time(&[16_096, 16_305], true, cycle), cycle * 32_401);
    }

    /// [`drain_burst`] is four messages, and at most half the capacity at a
    /// capacity of at least two; a capacity of one gets one.
    #[test]
    fn a_drain_burst_is_four_within_half_the_capacity() {
        assert_eq!(drain_burst(NZUsize!(1_024)), 4);
        assert_eq!(drain_burst(NonZeroUsize::MAX), 4);
        assert_eq!(drain_burst(NZUsize!(8)), 4);
        assert_eq!(drain_burst(NZUsize!(6)), 3);
        assert_eq!(drain_burst(NZUsize!(4)), 2);
        assert_eq!(drain_burst(NZUsize!(2)), 1);
        assert_eq!(drain_burst(NZUsize!(1)), 1);
    }

    /// A standing backlog drained at instants one cycle of the runtime's
    /// default clock apart leaves [`drain_burst`] messages at every instant:
    /// the receiver-wide allowance refills more than that per cycle, so the
    /// burst alone sets the pace, four messages per cycle at a capacity of
    /// 1,024 (4,000 per second at 1 ms) and one at a capacity of two.
    #[test]
    fn a_drain_returns_its_burst_at_every_instant() {
        let cycle = deterministic::Config::default().cycle().get();
        assert_eq!(cycle, Duration::from_millis(1));
        let origin = keys(1).remove(0);
        for capacity in [NZUsize!(1_024), NZUsize!(2)] {
            let (clock, now) = manual_clock();
            let mut pace = Pace::new(now);
            for millis in 0..10_000u64 {
                clock.store(millis, Ordering::Relaxed);
                let at = pace.now();
                let mut instant = 0;
                while at >= pace.drain_room(capacity) {
                    pace.spend(&origin, at);
                    instant += 1;
                }
                assert_eq!(instant, drain_burst(capacity), "at {millis} ms");
            }
        }
    }

    /// Spawns the consumer of `receiver`: it reads until `stop` passes, if
    /// given, and then keeps the receiver without reading, so what the
    /// receiver holds still counts for [`drain`].
    fn consume<R>(
        context: &deterministic::Context,
        mut receiver: Receiver<Key, R>,
        stop: Option<Duration>,
    ) where
        R: commonware_p2p::Receiver<Name = Key, Error = Error>,
    {
        context.child("consumer").spawn(move |context| async move {
            let Some(stop) = stop else {
                loop {
                    receiver.recv().await.unwrap();
                }
            };
            let until = context.current() + stop;
            while context.current() < until {
                select! {
                    message = receiver.recv() => {
                        message.unwrap();
                    },
                    _ = context.sleep_until(until) => {},
                }
            }
            future::pending::<()>().await;
            drop(receiver);
        });
    }

    /// A plain receiver of node 0 holds `backlog`, the index of each
    /// message's origin among `origins` origins in read order, when a
    /// [`drain`] with base [`DRAIN_BASE`] starts; with `flood`, every origin
    /// goes on sending at the quota's rate. Its consumer reads as [`consume`]
    /// says. Returns how the drain ended and how long it waited.
    fn drain_plain_backlog(
        origins: usize,
        backlog: impl IntoIterator<Item = usize>,
        flood: bool,
        stop: Option<Duration>,
    ) -> (Result<(), Duration>, Duration) {
        let backlog: Vec<_> = backlog.into_iter().collect();
        deterministic::Runner::default().start(|context| async move {
            let keys = keys(origins + 1);
            let (node, origins) = (keys[0].clone(), keys[1..].to_vec());
            let (feed, rx) = mpsc::unbounded_channel();
            // One more message, which the first read below returns.
            for origin in [0].into_iter().chain(backlog) {
                feed.send((origins[origin].clone(), IoBuf::from(vec![0])))
                    .unwrap();
            }
            let mut receiver = wrap_any(&context, &node, Feed(rx, NZUsize!(1_024)));
            // The first read queues the whole backlog in the receiver.
            receiver.recv().await.unwrap();
            if flood {
                context.child("feeder").spawn(move |context| async move {
                    let start = context.current();
                    let mut sent = 0u128;
                    loop {
                        let elapsed = context.current().duration_since(start).unwrap();
                        while sent < elapsed.as_nanos() * 1_024 / 1_000_000_000 {
                            for origin in &origins {
                                if feed.send((origin.clone(), IoBuf::from(vec![1]))).is_err() {
                                    return;
                                }
                            }
                            sent += 1;
                        }
                        context.sleep(Duration::from_millis(1)).await;
                    }
                });
            }
            consume(&context, receiver, stop);
            let started = context.current();
            let drained =
                super::drain_within(&context, std::slice::from_ref(&node), DRAIN_BASE).await;
            (drained, context.current().duration_since(started).unwrap())
        })
    }

    /// [`drain_plain_backlog`] with [`FLOODED_BACKLOG`] messages from each of
    /// two origins, read alternately, both of which go on sending.
    fn drain_flooded_backlog(stop: Option<Duration>) -> (Result<(), Duration>, Duration) {
        let backlog = (0..FLOODED_BACKLOG).flat_map(|_| 0..2);
        drain_plain_backlog(2, backlog, true, stop)
    }

    /// A receiver of node 0 behind a hold queues [`HELD_BACKLOG`] messages
    /// from one origin while the hold holds its receives; the hold is lifted
    /// and released, and a [`drain`] with base [`DRAIN_BASE`] starts while
    /// its consumer reads as [`consume`] says. Returns how the drain ended and
    /// how long it waited.
    fn drain_held_backlog(stop: Option<Duration>) -> (Result<(), Duration>, Duration) {
        deterministic::Runner::default().start(|context| async move {
            let keys = keys(2);
            let (node, origin) = (keys[0].clone(), keys[1].clone());
            let hold = Arc::new(Hold::<Key>::new());
            hold.set(&node, false, true);
            let shared: Arc<dyn Any + Send + Sync> = hold.clone();
            PAIRS.set(Some((shared.clone(), lift_any::<Key>)));
            let (feed, rx) = mpsc::unbounded_channel();
            let mut receiver = wrap_any(&context, &node, Feed(rx, NZUsize!(1_024)));
            PAIRS.set(None);
            for _ in 0..HELD_BACKLOG {
                feed.send((origin.clone(), IoBuf::from(vec![0]))).unwrap();
            }
            // A read while the node's receives are held queues the backlog.
            assert!(receiver.recv().now_or_never().is_none());
            hold.lift();
            RELEASED.set(Some(shared));
            consume(&context, receiver, stop);
            let started = context.current();
            let drained =
                super::drain_within(&context, std::slice::from_ref(&node), DRAIN_BASE).await;
            RELEASED.set(None);
            (drained, context.current().duration_since(started).unwrap())
        })
    }

    /// A backlog of the size a lifted ingress limit leaves at a plain
    /// receiver of a flooded run drains after more than [`DRAIN_BASE`] and
    /// within its limit: the base plus the largest origin backlog at one
    /// message per `INTERVAL`, while both origins go on sending.
    #[test]
    fn a_flooded_backlog_drains_within_its_limit() {
        let (drained, waited) = drain_flooded_backlog(None);
        assert_eq!(drained, Ok(()));
        assert!(waited > DRAIN_BASE, "{waited:?}");
        assert!(
            waited <= DRAIN_BASE + INTERVAL * FLOODED_BACKLOG,
            "{waited:?}"
        );
    }

    /// Planted fault: the consumer of the flooded backlog stops reading after
    /// 5 s and keeps its receiver, so the receiver stops releasing the
    /// messages the drain waits for. The drain fails at the limit computed
    /// from the backlog at its start, within one look at the queues.
    #[test]
    fn a_receiver_that_stops_releasing_fails_at_its_limit() {
        let limit = DRAIN_BASE + INTERVAL * FLOODED_BACKLOG;
        let (drained, waited) = drain_flooded_backlog(Some(SECOND * 5));
        assert_eq!(drained, Err(limit));
        assert!(
            waited >= limit && waited <= limit + DRAIN_POLL,
            "{waited:?}"
        );
    }

    /// More origins than `SENDERS` can keep the receiver-wide allowance busy
    /// with earlier-read messages: four origins read first hold 15,000
    /// messages each, and a fifth read after them holds 20,000, which wait
    /// behind theirs. The drain takes longer than the base plus the largest
    /// origin backlog at one message per `INTERVAL`, and ends within the limit
    /// that adds the other origins' messages at `SENDERS` per `INTERVAL`.
    #[test]
    fn a_late_read_origin_drains_within_its_limit() {
        const EARLY: u32 = 15_000;
        const LATE: u32 = 20_000;
        let backlog = (0..EARLY)
            .flat_map(|_| 1..=SENDERS)
            .chain((0..LATE).map(|_| 0));
        let (drained, waited) = drain_plain_backlog(SENDERS + 1, backlog, false, None);
        assert_eq!(drained, Ok(()), "{waited:?}");
        assert!(waited > DRAIN_BASE + INTERVAL * LATE, "{waited:?}");
        let others = EARLY * SENDERS as u32;
        assert!(
            waited <= DRAIN_BASE + INTERVAL * LATE + INTERVAL / SENDERS as u32 * others,
            "{waited:?}"
        );
    }

    /// A receiver behind a released hold returns its queue at most
    /// [`drain_burst`] messages per cycle and at least one, so [`HELD_BACKLOG`]
    /// messages drain after more than [`DRAIN_BASE`] and within the base plus
    /// one cycle per message. Planted: its consumer stops reading after 3 s,
    /// and the drain fails at that limit, within one look at the queues.
    #[test]
    fn a_held_backlog_drains_within_its_limit() {
        let cycle = deterministic::Config::default().cycle().get();
        let limit = DRAIN_BASE + cycle * HELD_BACKLOG;
        let (drained, waited) = drain_held_backlog(None);
        assert_eq!(drained, Ok(()));
        assert!(waited > DRAIN_BASE && waited <= limit, "{waited:?}");

        let (drained, waited) = drain_held_backlog(Some(SECOND * 3));
        assert_eq!(drained, Err(limit));
        assert!(
            waited >= limit && waited <= limit + DRAIN_POLL,
            "{waited:?}"
        );
    }

    /// How long node 0's receives are held in
    /// [`a_held_backlog_drains_while_two_origins_send_at_the_quota`].
    const FLOOD_HOLD: Duration = Duration::from_secs(5);

    /// A receiver behind a released hold keeps up with traffic within the
    /// quota. Node 0's receives are held for [`FLOOD_HOLD`] while two origins
    /// send at the quota's rate, 2,048 messages per second together, more
    /// than one message per cycle; the hold is lifted and released while both
    /// go on sending. A [`drain`], which waits until the receiver behind the
    /// released hold has an empty queue, ends within its limit while they
    /// still send, and the consumer gets every message in the order the
    /// network delivered it, with none lost or repeated.
    #[test]
    fn a_held_backlog_drains_while_two_origins_send_at_the_quota() {
        let (drained, delivered) = deterministic::Runner::default().start(|context| async move {
            let keys = keys(3);
            let (node, origins) = (keys[0].clone(), keys[1..].to_vec());
            let hold = Arc::new(Hold::<Key>::new());
            hold.set(&node, false, true);
            let shared: Arc<dyn Any + Send + Sync> = hold.clone();
            PAIRS.set(Some((shared.clone(), lift_any::<Key>)));
            let (feed, rx) = mpsc::unbounded_channel();
            let mut receiver = wrap_any(&context, &node, Feed(rx, NZUsize!(1_024)));
            PAIRS.set(None);
            context.child("feeder").spawn(move |context| async move {
                let start = context.current();
                let (mut sent, mut seq) = (0u128, 0u64);
                loop {
                    let elapsed = context.current().duration_since(start).unwrap();
                    while sent < elapsed.as_nanos() * 1_024 / 1_000_000_000 {
                        for origin in &origins {
                            let payload = IoBuf::from(seq.to_be_bytes().to_vec());
                            if feed.send((origin.clone(), payload)).is_err() {
                                return;
                            }
                            seq += 1;
                        }
                        sent += 1;
                    }
                    context.sleep(Duration::from_millis(1)).await;
                }
            });
            let delivered = Arc::new(Mutex::new(Vec::new()));
            let sink = delivered.clone();
            context.child("consumer").spawn(move |_| async move {
                loop {
                    let (_, payload) = receiver.recv().await.unwrap();
                    let seq = u64::from_be_bytes(payload.as_ref().try_into().unwrap());
                    sink.lock().push(seq);
                }
            });
            context.sleep(FLOOD_HOLD).await;
            assert!(delivered.lock().is_empty());
            hold.lift();
            RELEASED.set(Some(shared));
            let drained =
                super::drain_within(&context, std::slice::from_ref(&node), DRAIN_BASE).await;
            RELEASED.set(None);
            let delivered = delivered.lock().clone();
            (drained, delivered)
        });
        assert_eq!(drained, Ok(()));
        let held = FLOOD_HOLD.as_millis() as usize * 2_048 / 1_000;
        assert!(delivered.len() > held, "{} of {held}", delivered.len());
        assert!(
            delivered
                .iter()
                .enumerate()
                .all(|(index, seq)| *seq == index as u64),
            "a message left out of order, or was lost or repeated"
        );
    }

    /// Two receivers of node 0 behind one released hold, each with
    /// [`HELD_BACKLOG`] messages, read by one task that polls both together,
    /// as an engine's select loop does. Each paces its own queue on the
    /// runtime's clock, so the two together drain in less time than one of
    /// them needs at one message per cycle: the limit [`drain`] takes from the
    /// larger backlog holds for them.
    #[test]
    fn held_receivers_read_together_drain_within_their_limit() {
        let cycle = deterministic::Config::default().cycle().get();
        let (drained, waited) = deterministic::Runner::default().start(|context| async move {
            let keys = keys(2);
            let (node, origin) = (keys[0].clone(), keys[1].clone());
            let hold = Arc::new(Hold::<Key>::new());
            hold.set(&node, false, true);
            let shared: Arc<dyn Any + Send + Sync> = hold.clone();
            PAIRS.set(Some((shared.clone(), lift_any::<Key>)));
            let mut receivers = Vec::new();
            for _ in 0..2 {
                let (feed, rx) = mpsc::unbounded_channel();
                for _ in 0..HELD_BACKLOG {
                    feed.send((origin.clone(), IoBuf::from(vec![0]))).unwrap();
                }
                let mut receiver = wrap_any(&context, &node, Feed(rx, NZUsize!(1_024)));
                // A read while the node's receives are held queues the backlog.
                assert!(receiver.recv().now_or_never().is_none());
                receivers.push((receiver, feed));
            }
            PAIRS.set(None);
            hold.lift();
            RELEASED.set(Some(shared));
            let [(mut first, first_feed), (mut second, second_feed)]: [_; 2] =
                receivers.try_into().unwrap();
            context.child("consumer").spawn(move |_| async move {
                let _feeds = (first_feed, second_feed);
                loop {
                    select! {
                        message = first.recv() => {
                            message.unwrap();
                        },
                        message = second.recv() => {
                            message.unwrap();
                        },
                    }
                }
            });
            let started = context.current();
            let drained =
                super::drain_within(&context, std::slice::from_ref(&node), DRAIN_BASE).await;
            RELEASED.set(None);
            (drained, context.current().duration_since(started).unwrap())
        });
        assert_eq!(drained, Ok(()), "{waited:?}");
        assert!(waited < cycle * HELD_BACKLOG, "{waited:?}");
    }

    /// Under [`unpaced`] a receiver behind a released hold returns its whole
    /// queue at once, so the limit of a drain is its base: the backlog drains
    /// at once, and a consumer that reads nothing fails the drain at the base.
    #[test]
    fn an_unpaced_drain_has_its_base_as_limit() {
        let (drained, waited) = unpaced(|| drain_held_backlog(None));
        assert_eq!(drained, Ok(()));
        assert!(waited < SECOND, "{waited:?}");

        let (drained, waited) = unpaced(|| drain_held_backlog(Some(Duration::ZERO)));
        assert_eq!(drained, Err(DRAIN_BASE));
        assert!(
            waited >= DRAIN_BASE && waited <= DRAIN_BASE + DRAIN_POLL,
            "{waited:?}"
        );
    }

    /// The limit of a [`drain`] is fixed at its start and bounded by the
    /// senders' quota. Node 1 sends to node 0 as fast as the quota lets, from
    /// the network's start and on through the drain, and node 0 reads
    /// nothing. When the drain starts node 0 holds at most the quota's 1,024
    /// messages per second of the time since then plus one second's burst,
    /// so the limit exceeds the base by at most that time plus a second,
    /// although the backlog grows all through the wait.
    #[test]
    fn a_growing_backlog_has_a_limit_bounded_by_the_quota() {
        const FLOOD: Duration = Duration::from_secs(12);
        deterministic::Runner::seeded(1).start(|context| async move {
            let mut world = World::with(context, LINK, |_, _| {}).await;
            let mut sender = world.senders.remove(1);
            let to = world.peers[0].clone();
            world
                .context
                .child("flood")
                .spawn(move |context| async move {
                    loop {
                        while !sender
                            .send(Recipients::One(to.clone()), vec![0u8], false)
                            .is_empty()
                        {}
                        context.sleep(Duration::from_millis(1)).await;
                    }
                });
            world.sleep_to(FLOOD).await;
            let started = world.now();
            let node = std::slice::from_ref(&world.peers[0]);
            let Err(limit) = super::drain_within(&world.context, node, DRAIN_BASE).await else {
                panic!("node 0 reads nothing");
            };
            assert!(limit > DRAIN_BASE, "{limit:?}");
            assert!(limit <= DRAIN_BASE + started + SECOND, "{limit:?}");
        });
    }

    /// A plan armed inside an empty one's run, as a fault profile's inside a
    /// fault envelope's: the inner run counts as clogged, the outer run stays
    /// clogged after it, with its own empty plan armed again, and nothing is
    /// left after the outer run.
    #[test]
    fn a_nested_run_leaves_the_outer_run_clogged() {
        let peers = keys(PEERS);
        let plan = ClogPlan::new(vec![clog(0, Dir::Receive, 0, 2)]);
        Clogged::new((), ClogPlan::new(Vec::new())).run(|()| {
            assert!(!super::armed() && !clogged_run());
            Clogged::new((), plan).run(|()| {
                assert!(super::armed());
                prepare(&peers);
                assert!(clogged_run());
            });
            assert!(!super::armed() && clogged_run());
            assert!(ARMED.with_borrow(Option::is_some));
            assert!(ACTIVE.with_borrow(Option::is_none));
        });
        assert!(!clogged_run() && ARMED.with_borrow(Option::is_none));
    }

    /// A released hold lasts until a new hold starts, [`settle`] runs or the
    /// run ends, so a later [`drain`] never reads an earlier hold's queues.
    #[test]
    fn a_released_hold_ends_with_its_run() {
        let released = || RELEASED.with_borrow(Option::is_some);
        let plan = ClogPlan::new(vec![clog(0, Dir::Receive, 0, 2)]);
        armed(plan, move |world| async move {
            release_all().await;
            assert!(released());
            prepare(&world.peers);
            assert!(!released());
            release_all().await;
            assert!(released());
            attach(&world.context, &world.peers);
            assert!(!released());
            release_all().await;
            assert!(released());
            settle().await;
            assert!(!released());
            prepare(&world.peers);
            release_all().await;
            assert!(released());
        });
        assert!(!released());
    }

    #[test]
    fn held_messages_arrive_after_release_in_order() {
        let plan = ClogPlan::new(vec![clog(3, Dir::Both, 1, 2)]);
        armed(plan, |mut world| async move {
            assert!(clogged_run());
            world.sleep_to(Duration::from_millis(1_500)).await;
            world.send(0, 3, b"a");
            world.sleep_to(Duration::from_millis(1_600)).await;
            world.send(0, 3, b"b");
            world.sleep_to(Duration::from_millis(1_700)).await;
            world.send(0, 3, b"c");
            world.send(3, 0, b"d");

            let release = SECOND * 3;
            assert_eq!(world.recv_until(3, release - EARLY).await, None);
            assert_eq!(world.recv_until(0, release - EARLY).await, None);
            for message in [b"a", b"b", b"c"] {
                assert_eq!(world.recv(3).await, Some((0, message.to_vec())));
                assert!(world.now() >= release);
            }
            assert_eq!(world.recv(0).await, Some((3, b"d".to_vec())));
            assert_eq!(world.recv(3).await, None);
            assert_log(&[(SECOND, 3, true, true), (SECOND * 3, 3, false, false)]);
            assert_eq!(held_messages(), 4);
        });
    }

    #[test]
    fn release_all_cuts_short() {
        let plan = ClogPlan::new(vec![clog(3, Dir::Both, 1, 2), clog(3, Dir::Both, 5, 2)]);
        armed(plan, |mut world| async move {
            world.sleep_to(Duration::from_millis(1_500)).await;
            world.send(0, 3, b"held");
            world.sleep_to(SECOND * 2).await;
            release_all().await;
            assert!(near(world.now(), SECOND * 2));
            assert_eq!(world.recv(3).await, Some((0, b"held".to_vec())));
            assert!(near(world.now(), SECOND * 2));

            world.sleep_to(SECOND * 6).await;
            world.send(0, 3, b"late");
            assert_eq!(world.recv(3).await, Some((0, b"late".to_vec())));
            assert!(world.now() < SECOND * 6 + Duration::from_millis(20));
            assert_log(&[(SECOND, 3, true, true), (SECOND * 2, 3, false, false)]);
            assert!(clogged_run());
        });
    }

    #[test]
    fn settle_waits_for_the_last_clog() {
        let plan = ClogPlan::new(vec![clog(1, Dir::Send, 0, 2), clog(1, Dir::Receive, 1, 3)]);
        armed(plan, |world| async move {
            settle().await;
            let settled = world.now();
            assert!(near(settled, SECOND * 4));
            assert_log(&[
                (Duration::ZERO, 1, true, false),
                (SECOND, 1, true, true),
                (SECOND * 2, 1, false, true),
                (SECOND * 4, 1, false, false),
            ]);
            // The clogger is gone: neither call waits.
            release_all().await;
            settle().await;
            assert_eq!(world.now(), settled);
        });
    }

    /// Inside [`gated`], the clogger holds nothing until the run's first
    /// progress ([`open_when`]) and then applies the clogs active at that
    /// time; each keeps its drawn end.
    #[test]
    fn a_gated_plan_starts_at_the_first_progress() {
        let plan = ClogPlan::new(vec![clog(1, Dir::Send, 0, 2), clog(1, Dir::Receive, 1, 3)]);
        gated(SECOND * 3, || {
            armed(plan, |world| async move {
                assert!(gate_waits());
                let (clock, at) = (
                    world.context.child("progress"),
                    world.origin + Duration::from_millis(1_500),
                );
                open_when(&world.context, || async move {
                    clock.sleep_until(at).await;
                });
                world.sleep_to(Duration::from_millis(1_400)).await;
                assert!(log().is_empty(), "{:?}", log());
                settle().await;
                assert!(near(world.now(), SECOND * 4));
                assert!(!gate_waits());
                assert_log(&[
                    (Duration::from_millis(1_500), 1, true, true),
                    (SECOND * 2, 1, false, true),
                    (SECOND * 4, 1, false, false),
                ]);
            });
        });
        assert!(!gate_waits());
    }

    /// A gated run without progress gets its clogs at the gate's fallback: a
    /// clog that ended before it never holds anything, and the rest end as
    /// drawn.
    #[test]
    fn a_stalled_gated_plan_starts_at_its_fallback() {
        let plan = ClogPlan::new(vec![clog(1, Dir::Send, 0, 2), clog(1, Dir::Receive, 1, 3)]);
        gated(Duration::from_millis(2_500), || {
            armed(plan, |world| async move {
                assert!(gate_waits());
                world.sleep_to(Duration::from_millis(2_600)).await;
                assert!(!gate_waits());
                settle().await;
                assert!(near(world.now(), SECOND * 4));
                assert!(!gate_waits());
                assert_log(&[
                    (Duration::from_millis(2_500), 1, false, true),
                    (SECOND * 4, 1, false, false),
                ]);
            });
        });
    }

    /// A nested gate restores the outer gate's sender, and a disarmed plan
    /// leaves no gate waiting.
    #[test]
    fn a_gate_is_scoped_to_its_run() {
        let (outer, _opened) = oneshot::channel();
        gated(SECOND, || {
            GATE_OPEN.set(Some(outer));
            gated(SECOND, || {
                assert!(!gate_waits());
            });
            assert!(gate_waits());
            let _armed = Armed::new(ClogPlan::default());
            assert!(!gate_waits());
        });
        assert!(!gate_waits());
    }

    /// The gate's fallback must lie inside the clog window.
    #[test]
    #[should_panic(expected = "the onset gate must open within the clog window")]
    fn a_gate_past_the_clog_window_is_refused() {
        gated(CLOG_WINDOW + Duration::from_millis(1), || {});
    }

    #[test]
    fn clogs_on_other_nodes_and_directions_hold_only_their_part() {
        // Node 5 is node 1 of four; only what node 1 sends is held.
        let plan = ClogPlan::new(vec![clog(5, Dir::Send, 0, 2)]);
        armed(plan, |mut world| async move {
            world.sleep_to(Duration::from_millis(100)).await;
            world.send(1, 2, b"out");
            world.send(2, 1, b"in");
            world.send(0, 2, b"other");
            assert_eq!(world.recv(1).await, Some((2, b"in".to_vec())));
            assert_eq!(world.recv(2).await, Some((0, b"other".to_vec())));
            assert_eq!(world.recv_until(2, SECOND * 2 - EARLY).await, None);
            assert_eq!(world.recv(2).await, Some((1, b"out".to_vec())));
        });
    }

    #[test]
    fn empty_message_is_held() {
        let plan = ClogPlan::new(vec![clog(3, Dir::Both, 1, 2)]);
        armed(plan, |mut world| async move {
            world.sleep_to(Duration::from_millis(1_500)).await;
            world.send(3, 1, b"");
            assert_eq!(world.recv_until(1, SECOND * 3 - EARLY).await, None);
            assert_eq!(world.recv(1).await, Some((3, Vec::new())));
            assert!(world.now() >= SECOND * 3);
        });
    }

    #[test]
    fn split_halves_hold_alike() {
        let plan = ClogPlan::new(vec![clog(3, Dir::Receive, 1, 2)]);
        armed(plan, |mut world| async move {
            let receiver = world.receivers.pop().unwrap();
            let (mut even, mut odd) = receiver.split_with(
                world.context.child("split"),
                |(_, message): &Message<Key>| {
                    if message.as_ref()[0] % 2 == 0 {
                        SplitTarget::Primary
                    } else {
                        SplitTarget::Secondary
                    }
                },
            );
            world.sleep_to(Duration::from_millis(1_500)).await;
            for byte in 0..6u8 {
                world.send(0, 3, &[byte]);
            }
            let release = world.origin + SECOND * 3;
            for half in [&mut even, &mut odd] {
                let early = release - EARLY;
                assert_eq!(
                    recv_on(&world.context, &world.peers, half, early).await,
                    None
                );
            }
            let idle = release + IDLE;
            for (half, bytes) in [(&mut even, [0, 2, 4]), (&mut odd, [1, 3, 5])] {
                for byte in bytes {
                    let message = recv_on(&world.context, &world.peers, half, idle).await;
                    assert_eq!(message, Some((0, vec![byte])));
                    assert!(world.now() >= SECOND * 3);
                }
            }
            assert_eq!(held_messages(), 6);
        });
    }

    /// A split after a [`drain`] that read messages and was dropped before
    /// any `recv` routes what it read to the halves as the router routes
    /// later messages, ahead of them and in read order, with and without
    /// bursts: none is lost or repeated, and one routed to neither half
    /// reaches neither.
    #[test]
    fn a_split_keeps_what_a_drain_read() {
        for burst in [false, true] {
            with_burst_release(burst, || {
                deterministic::Runner::seeded(1).start(|context| async move {
                    let mut world = World::with(context, LINK, |_, _| {}).await;
                    for byte in 0..6u8 {
                        world.send(0, 3, &[byte]);
                    }
                    world.sleep_to(IDLE).await;
                    let node = std::slice::from_ref(&world.peers[3]);
                    assert!(
                        super::drain(&world.context, node, SECOND)
                            .now_or_never()
                            .is_none()
                    );
                    let receiver = world.receivers.pop().unwrap();
                    let (mut even, mut odd) = receiver.split_with(
                        world.context.child("split"),
                        |(_, message): &Message<Key>| match message.as_ref()[0] {
                            0 => SplitTarget::Both,
                            5 => SplitTarget::None,
                            byte if byte % 2 == 0 => SplitTarget::Primary,
                            _ => SplitTarget::Secondary,
                        },
                    );
                    for byte in 6..10u8 {
                        world.send(0, 3, &[byte]);
                    }
                    let deadline = world.origin + world.now() + IDLE;
                    for (half, bytes) in [
                        (&mut even, vec![0, 2, 4, 6, 8]),
                        (&mut odd, vec![0, 1, 3, 7, 9]),
                    ] {
                        for byte in bytes {
                            let message =
                                recv_on(&world.context, &world.peers, half, deadline).await;
                            assert_eq!(message, Some((0, vec![byte])), "burst {burst}");
                        }
                        let message = recv_on(&world.context, &world.peers, half, deadline).await;
                        assert_eq!(message, None, "burst {burst}");
                    }
                });
            });
        }
    }

    /// A split while a [`drain`] waits on the thread panics, with and without
    /// bursts, instead of leaving the drain blind to the messages the split
    /// hands the halves; once the drain is dropped, a split goes through.
    #[test]
    fn a_split_while_a_drain_waits_panics() {
        for burst in [false, true] {
            with_burst_release(burst, || {
                deterministic::Runner::seeded(1).start(|context| async move {
                    let mut world = World::with(context, LINK, |_, _| {}).await;
                    world.send(0, 3, &[0]);
                    world.sleep_to(IDLE).await;
                    {
                        let node = std::slice::from_ref(&world.peers[3]);
                        let mut waiting =
                            std::pin::pin!(super::drain(&world.context, node, SECOND));
                        assert!(waiting.as_mut().now_or_never().is_none());
                        let receiver = world.receivers.pop().unwrap();
                        let context = world.context.child("split");
                        let split = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            receiver.split_with(context, |_: &Message<Key>| SplitTarget::Primary)
                        }));
                        let message = split
                            .err()
                            .and_then(|payload| payload.downcast_ref::<String>().cloned())
                            .expect("the split must panic");
                        assert!(
                            message.contains("a receiver is split while a drain waits"),
                            "burst {burst}: {message}"
                        );
                    }
                    let receiver = world.receivers.pop().unwrap();
                    let _halves = receiver
                        .split_with(world.context.child("split"), |_: &Message<Key>| {
                            SplitTarget::Primary
                        });
                });
            });
        }
    }

    #[test]
    fn dropped_recv_loses_nothing() {
        let plan = ClogPlan::new(vec![clog(3, Dir::Receive, 1, 2)]);
        armed(plan, |mut world| async move {
            world.sleep_to(Duration::from_millis(1_100)).await;
            for byte in 0..40u8 {
                world.send(0, 3, &[byte]);
                // The message arrives within the window, and the sleep wins.
                let deadline = world.now() + Duration::from_millis(15);
                assert_eq!(world.recv_until(3, deadline).await, None);
            }
            assert!(world.now() < SECOND * 3);
            for byte in 0..40u8 {
                let message = world.recv_until(3, SECOND * 3 + IDLE).await;
                assert_eq!(message, Some((0, vec![byte])));
                assert!(world.now() >= SECOND * 3);
            }
            assert_eq!(held_messages(), 40);
        });
    }

    /// A release frees the whole backlog of a receiver that was read during
    /// the hold. The backlog leaves at most [`drain_burst`] messages at one
    /// instant, over successive instants, and other tasks run between them,
    /// so a consumer that forwards them to a bounded mailbox, as the p2p codec
    /// wrapper does, keeps pace: a task that counts its steps from the release
    /// advances over the instants. The runtime orders ready tasks at random, so
    /// a step falls on either side of a read; in one poll the backlog would
    /// leave at one instant and the count would not advance at all.
    #[test]
    fn a_release_leaves_a_few_messages_per_instant() {
        const BACKLOG: usize = 64;
        let plan = ClogPlan::new(vec![clog(1, Dir::Receive, 0, 1)]);
        armed(plan, |mut world| async move {
            world.sleep_to(SECOND / 10).await;
            for index in 0..BACKLOG {
                world.send(0, 1, &(index as u32).to_be_bytes());
            }
            let steps = Arc::new(AtomicUsize::new(0));
            let counter = steps.clone();
            let release = world.origin + SECOND;
            let _counting = world
                .context
                .child("counter")
                .spawn(move |context| async move {
                    context.sleep_until(release).await;
                    for _ in 0..BACKLOG * 4 {
                        counter.fetch_add(1, Ordering::Relaxed);
                        reschedule().await;
                    }
                });
            let burst = drain_burst(world.receivers[1].capacity());
            // The reader waits through the hold, so the backlog is queued by
            // the wrapper when the clog lifts.
            let mut instants: BTreeMap<Duration, Vec<usize>> = BTreeMap::new();
            for index in 0..BACKLOG {
                let message = world.recv_until(1, SECOND * 2).await;
                assert_eq!(message, Some((0, (index as u32).to_be_bytes().to_vec())));
                assert!(world.now() >= SECOND);
                instants
                    .entry(world.now())
                    .or_default()
                    .push(steps.load(Ordering::Relaxed));
            }
            assert!(
                instants.values().all(|steps| steps.len() <= burst),
                "more than {burst} released messages left at one instant: {instants:?}"
            );
            assert!(instants.len() >= BACKLOG.div_ceil(burst), "{instants:?}");
            let first = instants.values().next().unwrap()[0];
            let last = instants.values().next_back().unwrap()[0];
            assert!(
                last - first >= instants.len() / 2,
                "the counter did not advance over the release: {instants:?}"
            );
            assert_eq!(held_messages(), BACKLOG);
        });
    }

    /// A drain under sustained load. Nodes 0, 2 and 3 each send [`BATCH`]
    /// messages to node 1 every [`TICK`], within the quota, until [`STOP`].
    /// Node 1's receives are held until [`RELEASE`], so its queue holds more
    /// than twice its capacity, and node 2's sends are held during the drain,
    /// from 5 s to 6 s. Node 1 reads through the p2p codec's background
    /// receiver with `Sequential` decode, which drops a decoded message when
    /// its mailbox of the receiver's capacity is full; a consumer task empties
    /// the mailbox each time it runs.
    fn drain_under_load() -> ingress::Drain {
        let plan = ClogPlan::new(vec![clog(1, Dir::Receive, 0, 3), clog(2, Dir::Send, 5, 1)]);
        let drain = Arc::new(Mutex::new(None));
        let result = drain.clone();
        armed(plan, move |mut world| async move {
            let receiver = world.receivers.remove(1);
            let capacity = receiver.capacity().get();
            let (ingress, mut mailbox) = WrappedBackgroundReceiver::<_, Key, _, _, u64, _>::new(
                world.context.child("ingress"),
                receiver,
                (),
                NoopBlocker::default(),
                Sequential,
            );
            ingress.start();
            let delivered = Arc::new(Mutex::new(Vec::new()));
            let (sink, peers) = (delivered.clone(), world.peers.clone());
            let _consumer = world
                .context
                .child("consumer")
                .spawn(move |context| async move {
                    while let Some((peer, seq)) = mailbox.recv().await {
                        let from = peers.iter().position(|key| *key == peer).unwrap();
                        sink.lock().push((from, seq, context.current()));
                    }
                });
            let senders = [0, 2, 3];
            let mut next = [0u64; PEERS];
            let (mut held, mut last_held, mut sends) = (0, [0u64; PEERS], Vec::new());
            for tick in 1..(STOP.as_millis() / TICK.as_millis()) as u32 {
                let at = TICK * tick;
                world.sleep_to(at).await;
                for from in senders {
                    for _ in 0..BATCH {
                        world.send(from, 1, &next[from].encode());
                        next[from] += 1;
                    }
                    if at < RELEASE {
                        held += BATCH;
                        last_held[from] = next[from] - 1;
                    }
                }
                sends.push(at);
            }
            let sent = senders.len() * BATCH * sends.len();
            while delivered.lock().len() < sent && world.now() < DEADLINE {
                world.context.sleep(SECOND).await;
            }
            let delivered = delivered.lock().clone();
            let drained = delivered
                .iter()
                .filter(|(from, seq, _)| *seq <= last_held[*from])
                .map(|(_, _, at)| at.duration_since(world.origin).unwrap())
                .max()
                .unwrap_or_default();
            let during = sends
                .iter()
                .filter(|at| **at >= RELEASE && **at <= drained)
                .count()
                * senders.len()
                * BATCH;
            *result.lock() = Some(ingress::Drain {
                capacity,
                held,
                during,
                sent,
                delivered: delivered
                    .into_iter()
                    .map(|(from, seq, _)| (from, seq))
                    .collect(),
            });
        });
        drain.lock().take().unwrap()
    }

    const BATCH: usize = 100;
    const TICK: Duration = Duration::from_millis(100);
    const RELEASE: Duration = Duration::from_secs(3);
    const STOP: Duration = Duration::from_secs(6);
    const DEADLINE: Duration = Duration::from_secs(60);

    /// Healthy side of [`an_unpaced_release_fails_pace`]: messages that arrive
    /// while a backlog drains leave paced too, so the pacing check holds.
    #[test]
    fn a_paced_release_keeps_pace() {
        drain_under_load().check(true);
    }

    /// Planted fault: a release that returns its whole queue in one poll
    /// overflows the mailbox of [`drain_under_load`].
    #[test]
    #[should_panic(expected = "PACE violated")]
    fn an_unpaced_release_fails_pace() {
        unpaced(drain_under_load).check(true);
    }

    /// A run without unclog bursts keeps its releases paced.
    #[test]
    fn a_run_without_bursts_keeps_pace() {
        with_burst_release(false, drain_under_load).check(true);
        assert!(paced());
    }

    /// A run with unclog bursts releases its whole queue in one poll, so the
    /// mailbox of [`drain_under_load`] overflows; the setting ends with the
    /// run, also when it unwinds.
    #[test]
    fn a_burst_run_releases_unpaced_and_restores_pacing() {
        let burst = std::panic::catch_unwind(|| {
            with_burst_release(true, || drain_under_load().check(true));
        })
        .expect_err("a burst overflows the mailbox");
        let message = burst.downcast_ref::<String>().cloned().unwrap_or_default();
        assert!(message.contains("PACE violated"), "{message}");
        assert!(paced());
    }

    /// A drain reads what the network has ready and judges each message by
    /// the hold at its arrival: a message from a node whose sends are held
    /// stays queued, and the rest leave in arrival order behind the backlog.
    #[test]
    fn a_catch_up_judges_each_message_at_arrival() {
        let keys: Vec<Key> = (0..3u64)
            .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
            .collect();
        let hold = Arc::new(Hold::new());
        let (feed, rx) = mpsc::unbounded_channel();
        let network = Tap::new(Feed(rx, NZUsize!(1)));
        let mut queue = Queue::new(keys[1].clone(), hold.clone(), network.kept());
        let mut pace = Pace::new(manual_clock().1);
        let message = |from: usize, seq: u8| (keys[from].clone(), IoBuf::from(vec![seq]));
        let seq = |message: Option<Message<Key>>| message.map(|(_, payload)| payload.as_ref()[0]);
        hold.set(&keys[1], false, true);
        for sent in [message(0, 0), message(0, 1)] {
            feed.send(sent).unwrap();
            let read = network.try_take().expect("a message").unwrap();
            assert!(queue.push(read, &mut pace, NonZeroUsize::MAX).is_none());
        }
        assert_eq!(queue.ready(), None, "a held receiver releases nothing");
        hold.set(&keys[1], false, false);
        hold.set(&keys[2], true, false);
        for message in [message(2, 2), message(0, 3)] {
            feed.send(message).unwrap();
        }
        let before = held_messages();
        queue.catch_up(&network);
        assert_eq!(held_messages() - before, 1, "the held sender's message");
        assert_eq!(seq(queue.pop()), Some(0));
        assert_eq!(seq(queue.pop()), Some(1));
        assert_eq!(seq(queue.pop()), Some(3));
        assert_eq!(seq(queue.pop()), None, "node 2's sends are still held");
        hold.set(&keys[2], false, false);
        assert_eq!(seq(queue.pop()), Some(2));
    }

    /// A clock the test sets, in milliseconds. A sleep on it is over once the
    /// clock reaches its deadline and wakes nothing: the tests poll by hand.
    fn manual_clock() -> (Arc<AtomicU64>, Now) {
        let millis = Arc::new(AtomicU64::new(0));
        let read = millis.clone();
        let read: Arc<dyn Fn() -> SystemTime + Send + Sync> = Arc::new(move || {
            SystemTime::UNIX_EPOCH + Duration::from_millis(read.load(Ordering::Relaxed))
        });
        let clock = read.clone();
        let sleep_until = Arc::new(move |deadline| {
            let clock = clock.clone();
            futures::future::poll_fn(move |_| {
                if clock() >= deadline {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .boxed()
        });
        (millis, Now { read, sleep_until })
    }

    /// [`Pace::room`] is the first instant at which [`Pace::allows`] lets one
    /// of the given origins deliver, so a plain receiver that sleeps until
    /// then finds a message with room, and never wakes before it.
    #[test]
    fn room_is_the_first_instant_an_origin_is_allowed() {
        let keys = keys(3);
        let (_, now) = manual_clock();
        let at = |micros: u64| SystemTime::UNIX_EPOCH + Duration::from_micros(micros);
        for capacity in [NZUsize!(1), NZUsize!(2), NZUsize!(8)] {
            let mut pace = Pace::new(now.clone());
            for (from, micros) in [(0, 0), (0, 0), (1, 100), (0, 700), (2, 1_000), (0, 2_500)] {
                pace.spend(&keys[from], at(micros));
                for origins in [&keys[..1], &keys[1..], &keys[..]] {
                    let room = pace.room(origins, capacity).unwrap();
                    let before = room - Duration::from_nanos(1);
                    let allowed = |when| {
                        origins
                            .iter()
                            .any(|origin| pace.allows(origin, capacity, when))
                    };
                    assert!(allowed(room), "{capacity} {from} {micros}");
                    assert!(!allowed(before), "{capacity} {from} {micros}");
                }
            }
        }
    }

    /// Each origin delivers a burst of its share of the capacity at once (here
    /// 2 of 8) and then one message per quota interval, refilled by the
    /// clock: a yield with no time passing frees nothing, and a short gap
    /// frees one message, not a second burst, while a long gap does. Another
    /// origin with room passes ahead, and each origin keeps its order. Under
    /// [`unpaced`] everything leaves with no yield.
    #[test]
    fn a_paced_origin_spends_a_burst_then_the_quota() {
        let keys = keys(2);
        let (clock, now) = manual_clock();
        let (feed, rx) = mpsc::unbounded_channel();
        let mut paced = Paced::new(Tap::new(Feed(rx, NZUsize!(8))), now);
        let send = |from: usize, seq: u8| {
            feed.send((keys[from].clone(), IoBuf::from(vec![seq])))
                .unwrap();
        };
        let read = |message: Result<Message<Key>, Error>| {
            let (origin, payload) = message.unwrap();
            let from = keys.iter().position(|key| *key == origin).unwrap();
            (from, payload.as_ref()[0])
        };
        let at_once = |paced: &mut Paced<Key, Feed>| paced.recv().now_or_never().map(read);
        let after_a_yield = |paced: &mut Paced<Key, Feed>| {
            let mut next = Box::pin(paced.recv());
            assert!((&mut next).now_or_never().is_none(), "no yield");
            (&mut next).now_or_never().map(read)
        };
        let advance = |millis: u64| clock.fetch_add(millis, Ordering::Relaxed);

        for (from, seq) in [(0, 0), (0, 1), (0, 2), (1, 0), (0, 3), (0, 4)] {
            send(from, seq);
        }
        assert_eq!(at_once(&mut paced), Some((0, 0)));
        assert_eq!(at_once(&mut paced), Some((0, 1)), "the burst");
        assert_eq!(at_once(&mut paced), Some((1, 0)), "origin 1 has room");
        assert_eq!(at_once(&mut paced), None, "origin 0 has no room");
        assert_eq!(after_a_yield(&mut paced), None, "no time passed");
        for seq in 2..5 {
            advance(1);
            assert_eq!(at_once(&mut paced), Some((0, seq)), "one per interval");
            assert_eq!(at_once(&mut paced), None);
        }

        // A second wave a millisecond later frees one message, not a burst.
        advance(1);
        send(0, 5);
        send(0, 6);
        assert_eq!(at_once(&mut paced), Some((0, 5)));
        assert_eq!(at_once(&mut paced), None, "a short gap refills one");
        advance(1);
        assert_eq!(at_once(&mut paced), Some((0, 6)));

        // A long gap refills the burst.
        advance(10);
        for seq in 7..10 {
            send(0, seq);
        }
        assert_eq!(at_once(&mut paced), Some((0, 7)));
        assert_eq!(at_once(&mut paced), Some((0, 8)), "a burst again");
        assert_eq!(at_once(&mut paced), None);
        advance(1);
        assert_eq!(at_once(&mut paced), Some((0, 9)));

        unpaced(|| {
            for seq in 10..13 {
                send(0, seq);
            }
            for seq in 10..13 {
                assert_eq!(at_once(&mut paced), Some((0, seq)));
            }
        });
    }

    /// A receiver whose capacity is smaller than its senders delivers at most
    /// its capacity at once, plain or held: here 2 of three origins with one
    /// message each, and the third after the clock advances, at once (plain) or
    /// through the drain (held). Under [`unpaced`] all three leave at once.
    #[test]
    fn a_receiver_delivers_at_most_its_capacity_at_once() {
        let keys = keys(4);
        let me = keys[3].clone();
        let read = |message: Result<Message<Key>, Error>| {
            let (origin, payload) = message.unwrap();
            let from = keys.iter().position(|key| *key == origin).unwrap();
            (from, payload.as_ref()[0])
        };
        let three = |feed: &mpsc::UnboundedSender<Message<Key>>| {
            for key in &keys[..3] {
                feed.send((key.clone(), IoBuf::from(vec![0]))).unwrap();
            }
        };

        let (clock, now) = manual_clock();
        let (feed, rx) = mpsc::unbounded_channel();
        let mut plain = Receiver::plain_with(now, Feed(rx, NZUsize!(2)));
        three(&feed);
        assert_eq!(plain.recv().now_or_never().map(read), Some((0, 0)));
        assert_eq!(plain.recv().now_or_never().map(read), Some((1, 0)));
        assert_eq!(plain.recv().now_or_never().map(read), None, "the capacity");
        clock.fetch_add(1, Ordering::Relaxed);
        assert_eq!(plain.recv().now_or_never().map(read), Some((2, 0)));
        unpaced(|| {
            three(&feed);
            for from in 0..3 {
                assert_eq!(plain.recv().now_or_never().map(read), Some((from, 0)));
            }
        });

        let hold = Arc::new(Hold::new());
        let (clock, now) = manual_clock();
        let (feed, rx) = mpsc::unbounded_channel();
        let mut held = Receiver::held(
            now,
            Tap::new(Feed(rx, NZUsize!(2))),
            me.clone(),
            hold.clone(),
        );
        let before = held_messages();
        three(&feed);
        assert_eq!(held.recv().now_or_never().map(read), Some((0, 0)));
        assert_eq!(held.recv().now_or_never().map(read), Some((1, 0)));
        assert_eq!(held.recv().now_or_never().map(read), None, "the capacity");
        assert_eq!(hold.queued_at(std::slice::from_ref(&me)), 1);
        assert_eq!(held_messages(), before, "queued, not held");
        let mut next = Box::pin(held.recv());
        assert!((&mut next).now_or_never().is_none(), "the drain waits");
        clock.fetch_add(1, Ordering::Relaxed);
        assert_eq!((&mut next).now_or_never().map(read), Some((2, 0)));
    }

    /// Two plain receivers of one task, as an actor's select loop polls its
    /// vote and certificate receivers, each with a backlog from one origin
    /// that leaves at the quota's rate: while only messages without room
    /// wait, neither wakes the task itself. The deterministic runtime polls a
    /// task once per wake and keeps every wake, so two receivers that each
    /// woke the task on every poll would double its polls at each step of
    /// the clock. Each turn of the loop receives one message and makes one
    /// future per receiver, and each future wakes the task at most once,
    /// when the clock gives its message room.
    #[test]
    fn paced_receivers_wait_without_waking_their_task() {
        const MESSAGES: u8 = 16;
        const TURNS: usize = 2 * MESSAGES as usize;
        const POLLS: usize = 2 * TURNS + 1;
        deterministic::Runner::default().start(|context| async move {
            let keys = keys(1);
            let mut feeds = Vec::new();
            let mut receivers = Vec::new();
            for _ in 0..2 {
                let (feed, rx) = mpsc::unbounded_channel();
                for seq in 0..MESSAGES {
                    feed.send((keys[0].clone(), IoBuf::from(vec![seq])))
                        .unwrap();
                }
                feeds.push(feed);
                receivers.push(Receiver::plain(&context, Feed(rx, NZUsize!(1))));
            }
            let (mut votes, mut certificates) = (receivers.remove(0), receivers.remove(0));
            let mut turns = Box::pin(async move {
                let mut received = [Vec::new(), Vec::new()];
                for _ in 0..TURNS {
                    let (index, (_, payload)) = select! {
                        message = votes.recv() => (0, message.unwrap()),
                        message = certificates.recv() => (1, message.unwrap()),
                    };
                    received[index].push(payload.as_ref()[0]);
                }
                received
            });
            let polls = Arc::new(AtomicUsize::new(0));
            let counted = polls.clone();
            let received = context
                .child("receive")
                .spawn(move |_| {
                    futures::future::poll_fn(move |cx| {
                        if counted.fetch_add(1, Ordering::Relaxed) == POLLS {
                            return std::task::Poll::Ready(None);
                        }
                        turns.as_mut().poll(cx).map(Some)
                    })
                })
                .await
                .unwrap();
            let polls = polls.load(Ordering::Relaxed);
            let received = received.unwrap_or_else(|| {
                panic!("the task was polled more than {POLLS} times for {TURNS} messages")
            });
            let sent: Vec<u8> = (0..MESSAGES).collect();
            assert_eq!(received, [sent.clone(), sent], "each in order, none lost");
            assert!(polls <= POLLS, "{polls} polls");
            drop(feeds);
        });
    }

    /// A held receiver applies the pacing on its way through (a capacity of
    /// 1, so a burst of one message, on a clock the test advances): a message
    /// whose origin has no room is queued, not held, and leaves through the
    /// drain, one message per cycle at this capacity, in arrival order, and
    /// not before the clock gives the drain room. Every message is read
    /// from the network when the receiver is polled, judged by the hold at
    /// that time and counted for [`drain`]: a pile from one origin joins the
    /// queue at once, both while the queue drains and while that origin is
    /// held, and nothing waits outside the queue. What the drain returns
    /// spends the allowance, and the clock refills it.
    #[test]
    fn a_held_receiver_queues_a_message_without_room() {
        let keys = keys(3);
        let me = keys[1].clone();
        let hold = Arc::new(Hold::new());
        let (clock, now) = manual_clock();
        let (feed, rx) = mpsc::unbounded_channel();
        let mut receiver = Receiver::held(
            now,
            Tap::new(Feed(rx, NZUsize!(1))),
            me.clone(),
            hold.clone(),
        );
        let send = |from: usize, seq: u8| {
            feed.send((keys[from].clone(), IoBuf::from(vec![seq])))
                .unwrap();
        };
        let read = |message: Result<Message<Key>, Error>| {
            let (origin, payload) = message.unwrap();
            let from = keys.iter().position(|key| *key == origin).unwrap();
            (from, payload.as_ref()[0])
        };
        let at_once = |receiver: &mut Receiver<Key, Feed>| receiver.recv().now_or_never().map(read);
        let after_a_cycle = |receiver: &mut Receiver<Key, Feed>| {
            clock.fetch_add(1, Ordering::Relaxed);
            receiver.recv().now_or_never().map(read)
        };
        let queued = || hold.queued_at(std::slice::from_ref(&me));

        // Messages without room queue and drain in arrival order; an origin
        // with room waits behind them.
        for (from, seq) in [(0, 0), (0, 1), (0, 2), (2, 0)] {
            send(from, seq);
        }
        let before = held_messages();
        assert_eq!(at_once(&mut receiver), Some((0, 0)), "origin 0 has room");
        assert_eq!(at_once(&mut receiver), None, "origin 0 has no room");
        assert_eq!(queued(), 3, "what is ready joins the queue while it waits");
        assert_eq!(
            at_once(&mut receiver),
            None,
            "the drain waits for the clock"
        );
        assert_eq!(after_a_cycle(&mut receiver), Some((0, 1)));
        assert_eq!(queued(), 2, "the rest stay queued");
        assert_eq!(after_a_cycle(&mut receiver), Some((0, 2)));
        assert_eq!(after_a_cycle(&mut receiver), Some((2, 0)));
        assert_eq!(at_once(&mut receiver), None, "nothing ready");
        assert_eq!(held_messages(), before, "a paced message is not held");

        // A pile from one origin during a drain joins the queue at once, each
        // message judged by the hold when it is read.
        hold.set(&keys[2], true, false);
        send(2, 1);
        assert_eq!(at_once(&mut receiver), None, "origin 2 is held");
        assert_eq!(held_messages(), before + 1);
        hold.set(&keys[2], false, false);
        send(0, 3);
        assert_eq!(
            after_a_cycle(&mut receiver),
            Some((2, 1)),
            "the released backlog"
        );
        for seq in 4..8 {
            send(0, seq);
        }
        assert_eq!(after_a_cycle(&mut receiver), Some((0, 3)));
        assert_eq!(queued(), 4, "the whole pile joined the queue at once");
        assert_eq!(held_messages(), before + 1, "read while not held");
        hold.set(&keys[0], true, false);
        send(0, 8);
        assert_eq!(at_once(&mut receiver), None, "origin 0 is held");
        assert_eq!(held_messages(), before + 2, "read while held");
        hold.set(&keys[0], false, false);
        for seq in 4..9 {
            assert_eq!(after_a_cycle(&mut receiver), Some((0, seq)));
        }
        assert_eq!(queued(), 0);

        // A pile from a held origin is queued, held, in the poll that reads it.
        hold.set(&keys[0], true, false);
        for seq in 9..12 {
            send(0, seq);
        }
        assert_eq!(at_once(&mut receiver), None);
        assert_eq!(queued(), 3);
        assert_eq!(held_messages(), before + 5);
        hold.set(&keys[0], false, false);
        for seq in 9..12 {
            assert_eq!(after_a_cycle(&mut receiver), Some((0, seq)));
        }
        assert_eq!(at_once(&mut receiver), None);

        // What the drain returns spends the allowance: with the allowance
        // full again, a drained pile leaves no room for a message after it,
        // until the clock refills it.
        clock.fetch_add(20, Ordering::Relaxed);
        hold.set(&keys[0], true, false);
        for seq in 12..15 {
            send(0, seq);
        }
        assert_eq!(at_once(&mut receiver), None);
        hold.set(&keys[0], false, false);
        for seq in 12..15 {
            assert_eq!(after_a_cycle(&mut receiver), Some((0, seq)));
        }
        send(0, 15);
        assert_eq!(at_once(&mut receiver), None, "the drain spent the room");
        assert_eq!(queued(), 1);
        assert_eq!(after_a_cycle(&mut receiver), Some((0, 15)));
        clock.fetch_add(20, Ordering::Relaxed);
        send(0, 16);
        assert_eq!(at_once(&mut receiver), Some((0, 16)), "room again");

        unpaced(|| {
            for seq in 17..20 {
                send(0, seq);
            }
            for seq in 17..20 {
                assert_eq!(at_once(&mut receiver), Some((0, seq)));
            }
        });
    }

    /// A held receiver that waits for room to drain its queue reads each
    /// message as it arrives (a capacity of 1, so a drain of one message per
    /// cycle, on a clock the test advances), judged by the hold at that time:
    /// a message that arrives while its origin is held counts as held even
    /// when the hold ends before the drain has room, and a message read before
    /// its origin is held does not. The hold decides what leaves when the
    /// drain has room, and the queue leaves in arrival order.
    #[test]
    fn a_hold_during_a_wait_for_room_holds_what_arrives() {
        let keys = keys(3);
        let me = keys[1].clone();
        let hold = Arc::new(Hold::new());
        let (clock, now) = manual_clock();
        let (feed, rx) = mpsc::unbounded_channel();
        let mut receiver = Receiver::held(
            now,
            Tap::new(Feed(rx, NZUsize!(1))),
            me.clone(),
            hold.clone(),
        );
        let send = |from: usize, seq: u8| {
            feed.send((keys[from].clone(), IoBuf::from(vec![seq])))
                .unwrap();
        };
        let read = |message: Result<Message<Key>, Error>| {
            let (origin, payload) = message.unwrap();
            let from = keys.iter().position(|key| *key == origin).unwrap();
            (from, payload.as_ref()[0])
        };
        let at_once = |receiver: &mut Receiver<Key, Feed>| receiver.recv().now_or_never().map(read);
        let cycle = || {
            clock.fetch_add(1, Ordering::Relaxed);
        };

        // A hold that opens and ends while the drain waits holds what arrives.
        send(0, 0);
        send(0, 1);
        let before = held_messages();
        assert_eq!(at_once(&mut receiver), Some((0, 0)), "origin 0 has room");
        let mut next = Box::pin(receiver.recv());
        assert!((&mut next).now_or_never().is_none(), "the drain waits");
        hold.set(&keys[2], true, false);
        send(2, 0);
        assert!((&mut next).now_or_never().is_none(), "the drain waits");
        assert_eq!(held_messages(), before + 1, "read while origin 2 is held");
        hold.set(&keys[2], false, false);
        cycle();
        assert_eq!((&mut next).now_or_never().map(read), Some((0, 1)));
        drop(next);

        // A message read before its origin is held is not held, and the hold
        // keeps it queued until it ends.
        send(2, 1);
        assert_eq!(at_once(&mut receiver), None, "the drain waits");
        hold.set(&keys[2], true, false);
        cycle();
        assert_eq!(at_once(&mut receiver), None, "origin 2 is held");
        assert_eq!(held_messages(), before + 1, "read before origin 2 was held");
        hold.set(&keys[2], false, false);
        assert_eq!(at_once(&mut receiver), Some((2, 0)));
        cycle();
        assert_eq!(at_once(&mut receiver), Some((2, 1)));
        assert_eq!(at_once(&mut receiver), None, "nothing queued");
    }

    /// Under [`stalled`] a held receiver returns nothing once the release
    /// ran, also a message that arrives in the poll that sees the release: it
    /// stays queued.
    #[test]
    fn a_stalled_release_returns_nothing_that_arrives_with_it() {
        let keys = keys(2);
        let me = keys[1].clone();
        let hold = Arc::new(Hold::new());
        let (_clock, now) = manual_clock();
        let (feed, rx) = mpsc::unbounded_channel();
        let mut receiver = Receiver::held(
            now,
            Tap::new(Feed(rx, NZUsize!(4))),
            me.clone(),
            hold.clone(),
        );
        stalled(|| {
            let mut next = Box::pin(receiver.recv());
            assert!((&mut next).now_or_never().is_none(), "nothing arrived");
            STALL_RELEASED.set(true);
            feed.send((keys[0].clone(), IoBuf::from(vec![0]))).unwrap();
            assert!(
                (&mut next).now_or_never().is_none(),
                "the release frees nothing"
            );
            assert_eq!(hold.queued_at(std::slice::from_ref(&me)), 1);
        });
    }

    /// A held receiver's capacity is at least two, so [`capacity`] rejects
    /// one.
    #[test]
    #[should_panic(expected = "a held receiver's capacity is at least two")]
    fn a_capacity_of_one_is_rejected() {
        capacity(NZUsize!(1), || ());
    }

    /// A receiver over an unbounded channel, as the simulated network's is,
    /// that reports the given capacity.
    #[derive(Debug)]
    struct Feed(mpsc::UnboundedReceiver<Message<Key>>, NonZeroUsize);

    impl commonware_p2p::Receiver for Feed {
        type Error = Error;
        type Name = Key;

        async fn recv(&mut self) -> Result<Message<Key>, Error> {
            self.0.recv().await.ok_or(Error::NetworkClosed)
        }

        fn capacity(&self) -> NonZeroUsize {
            self.1
        }
    }

    /// The delays of messages from node 0 to node 1, one every 100 ms for 120 s,
    /// on a link with a 500 ms latency and a 500 ms jitter.
    async fn pair_delays(mut world: World) -> Vec<Duration> {
        const MESSAGES: u32 = 1_200;
        let gap = Duration::from_millis(100);
        let mut sent = Vec::new();
        let mut delays = Vec::new();
        for index in 0..=MESSAGES {
            let deadline = if index == MESSAGES {
                gap * MESSAGES + SECOND * 30
            } else {
                gap * index
            };
            while let Some((from, message)) = world.recv_until(1, deadline).await {
                assert_eq!(from, 0);
                let at: Duration = sent[u32::from_be_bytes(message.try_into().unwrap()) as usize];
                delays.push(world.now() - at);
            }
            if index < MESSAGES {
                world.send(0, 1, &index.to_be_bytes());
                sent.push(world.now());
            }
        }
        assert_eq!(delays.len(), MESSAGES as usize);
        delays
    }

    const SLOW_LINK: Link = Link {
        latency: Duration::from_millis(500),
        jitter: Duration::from_millis(500),
        success_rate: probability!(1.0),
    };

    #[test]
    fn release_keeps_the_link_delay() {
        let bound = SECOND * 5;
        let unarmed = deterministic::Runner::seeded(1).start(|context| async move {
            pair_delays(World::new(context, SLOW_LINK).await).await
        });
        assert!(unarmed.iter().all(|delay| *delay < bound));

        let plan = ClogPlan::new(vec![clog(2, Dir::Both, 0, 1)]);
        armed_on(plan, SLOW_LINK, move |world| async move {
            let delays = pair_delays(world).await;
            let worst = delays.iter().max().unwrap();
            assert!(*worst < bound, "worst delay {worst:?}");
            assert_log(&[(Duration::ZERO, 2, true, true), (SECOND, 2, false, false)]);
        });
    }

    const AGENTS: usize = 10;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Raw,
        Wrapped,
        RawSplit,
        WrappedSplit,
    }

    async fn drain<R: commonware_p2p::Receiver>(
        mut receiver: R,
        index: usize,
        done: mpsc::UnboundedSender<usize>,
    ) {
        for _ in 0..AGENTS {
            receiver.recv().await.unwrap();
        }
        done.send(index).unwrap();
    }

    /// The auditor state and the finish order of a random exchange among
    /// [`AGENTS`] agents on lossy, jittered links. The wrapped modes call
    /// [`attach`] and receive through [`wrap`]; the split modes split each
    /// receiver first.
    fn exchange(seed: u64, mode: Mode) -> (String, Vec<usize>) {
        deterministic::Runner::seeded(seed).start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(AGENTS),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();
            let keys = keys(AGENTS);
            let wrapped = matches!(mode, Mode::Wrapped | Mode::WrappedSplit);
            if wrapped {
                attach(&context, &keys);
            }
            let (done, mut finished) = mpsc::unbounded_channel();
            let mut senders = Vec::new();
            for (index, key) in keys.iter().enumerate() {
                let (sender, receiver) = oracle
                    .control(key.clone())
                    .register(CHANNEL, Quota::per_second(NZU32!(u32::MAX)))
                    .await
                    .unwrap();
                senders.push(sender);
                let done = done.clone();
                let task = context.child("agent_receiver");
                let split = context.child("split");
                let primary = |_: &Message<Key>| SplitTarget::Primary;
                match mode {
                    Mode::Raw => drop(task.spawn(move |_| drain(receiver, index, done))),
                    Mode::Wrapped => {
                        let receiver = wrap(&context, key, receiver);
                        drop(task.spawn(move |_| drain(receiver, index, done)));
                    }
                    Mode::RawSplit => {
                        let (receiver, _) = receiver.split_with(split, primary);
                        drop(task.spawn(move |_| drain(receiver, index, done)));
                    }
                    Mode::WrappedSplit => {
                        let (receiver, _) =
                            wrap(&context, key, receiver).split_with(split, primary);
                        drop(task.spawn(move |_| drain(receiver, index, done)));
                    }
                }
            }
            let mut manager = oracle.manager();
            manager.track(0, Set::from_iter_dedup(keys.iter().cloned()));
            assert!(manager.peer_set(0).await.is_some());
            for from in &keys {
                for to in keys.iter().filter(|to| *to != from) {
                    let link = Link {
                        latency: Duration::from_millis(5),
                        jitter: Duration::from_millis(2),
                        success_rate: probability!(0.75),
                    };
                    oracle
                        .add_link(from.clone(), to.clone(), link)
                        .await
                        .unwrap();
                }
            }
            context
                .child("agent_sender")
                .spawn(|mut context| async move {
                    loop {
                        let index = context.random_range(0..AGENTS);
                        let message = format!("hello from {index}").into_bytes();
                        senders[index].send(Recipients::All, message, false);
                        reschedule().await;
                    }
                });
            let mut order = Vec::new();
            for _ in 0..AGENTS {
                order.push(finished.recv().await.unwrap());
            }
            (context.auditor().state(), order)
        })
    }

    #[test]
    fn unarmed_wrapper_is_invisible() {
        let empty = || Clogged {
            inner: (),
            plan: ClogPlan::default(),
        };
        for seed in 0..8 {
            let raw = exchange(seed, Mode::Raw);
            assert_eq!(exchange(seed, Mode::Wrapped), raw, "seed {seed}");
            assert_eq!(
                empty().run(|()| (exchange(seed, Mode::Wrapped), clogged_run())),
                (raw.clone(), false),
                "seed {seed}"
            );
            let raw_split = exchange(seed, Mode::RawSplit);
            assert_eq!(exchange(seed, Mode::WrappedSplit), raw_split, "seed {seed}");
            assert_eq!(
                empty().run(|()| exchange(seed, Mode::WrappedSplit)),
                raw_split,
                "seed {seed}"
            );

            // The check sees a hold: one short clog changes the run.
            let plan = ClogPlan::new(vec![Clog {
                node: 0,
                dir: Dir::Receive,
                start: Duration::ZERO,
                length: CLOG_STEP,
            }]);
            let clogged = Clogged { inner: (), plan }.run(|()| exchange(seed, Mode::Wrapped));
            assert_ne!(clogged.0, raw.0, "seed {seed}");
        }
        assert!(empty().run(|()| log()).is_empty());
    }

    #[test]
    fn size_hint_has_no_upper_bound() {
        assert_eq!(<[u8; 4] as Arbitrary>::size_hint(0), (4, Some(4)));
        assert_eq!(<Clogged<[u8; 4]> as Arbitrary>::size_hint(0), (4, None));
        assert_eq!(
            <Clogged<[u8; 4]> as Arbitrary>::try_size_hint(0).unwrap(),
            (4, None)
        );
    }

    #[test]
    fn clogged_decodes_inner_unchanged() {
        assert_eq!(
            <Clogged<FuzzInput> as Arbitrary>::size_hint(0),
            <FuzzInput as Arbitrary>::size_hint(0)
        );
        let mut rng = commonware_utils::test_rng();
        for case in 0..2_000 {
            let mut data = vec![0u8; rng.random_range(0..=600)];
            rng.fill_bytes(&mut data);
            let plain = FuzzInput::arbitrary_take_rest(Unstructured::new(&data));
            let clogged = Clogged::<FuzzInput>::arbitrary_take_rest(Unstructured::new(&data));
            assert_eq!(
                format!("{:?}", plain.as_ref().ok()),
                format!("{:?}", clogged.as_ref().ok().map(|c| &c.inner)),
                "case {case}"
            );
            if let Ok(clogged) = clogged {
                assert_eq!(clogged.plan, ClogPlan::draw_some(&data));
            }
        }
    }

    /// The order in which the clogs of a plan are released, as indices into
    /// the plan, earliest end first.
    fn release_order(clogs: &[Clog]) -> Vec<usize> {
        let mut order: Vec<usize> = (0..clogs.len()).collect();
        order.sort_by_key(|&i| clogs[i].end());
        order
    }

    /// Whether `clogs` has the shape of a swizzle: 2 or more clogs on node
    /// bytes `b, b + 1, ...`, one direction, starts one step `g` apart in clog
    /// order, all held together after the last start, and releases one step
    /// `g` apart.
    pub(crate) fn is_swizzle(clogs: &[Clog]) -> bool {
        if clogs.len() < 2 {
            return false;
        }
        let step = clogs[1].start.saturating_sub(clogs[0].start);
        let mut ends: Vec<Duration> = clogs.iter().map(Clog::end).collect();
        ends.sort();
        !step.is_zero()
            && clogs.iter().enumerate().all(|(i, clog)| {
                usize::from(clog.node) == usize::from(clogs[0].node) + i
                    && clog.dir == clogs[0].dir
                    && clog.start == clogs[0].start + step * i as u32
            })
            && clogs[clogs.len() - 1].start < ends[0]
            && ends.windows(2).all(|pair| pair[1] - pair[0] == step)
    }

    #[test]
    fn swizzle_holds_distinct_nodes_and_releases_in_every_order() {
        let mut rng = commonware_utils::test_rng();
        let mut orders: BTreeMap<usize, BTreeSet<Vec<usize>>> = BTreeMap::new();
        for _ in 0..4_000 {
            let mut bytes = vec![0u8; PLAN_TAIL_BYTES];
            rng.fill_bytes(&mut bytes);
            let clogs = swizzle(&mut FuzzRng::new(bytes.clone()));
            assert_eq!(clogs, swizzle(&mut FuzzRng::new(bytes)));
            let count = clogs.len();
            assert!((2..=MAX_CLOGS).contains(&count), "{clogs:?}");
            assert!(is_swizzle(&clogs), "{clogs:?}");
            for clog in &clogs {
                assert!(!clog.length.is_zero(), "{clogs:?}");
                assert!(clog.length <= MAX_CLOG_LENGTH, "{clogs:?}");
                assert!(clog.end() <= CLOG_WINDOW, "{clogs:?}");
                assert!(clog.start.as_millis() % CLOG_STEP.as_millis() == 0);
                assert!(clog.length.as_millis() % CLOG_STEP.as_millis() == 0);
            }
            for participants in count..=21 {
                let nodes: BTreeSet<usize> = clogs
                    .iter()
                    .map(|clog| usize::from(clog.node) % participants)
                    .collect();
                assert_eq!(nodes.len(), count, "{participants}: {clogs:?}");
            }
            orders
                .entry(count)
                .or_default()
                .insert(release_order(&clogs));
        }
        // Every order of release comes up, the same and the reverse among them.
        assert_eq!(orders[&2].len(), 2, "{orders:?}");
        assert_eq!(orders[&3].len(), 6, "{orders:?}");
        assert!(orders[&3].contains(&vec![0, 1, 2]));
        assert!(orders[&3].contains(&vec![2, 1, 0]));
    }

    #[test]
    fn draw_gives_plain_and_swizzle_plans() {
        let mut rng = commonware_utils::test_rng();
        let (mut empty, mut swizzles, mut plain) = (0, 0, 0);
        for _ in 0..4_000 {
            let mut data = vec![0u8; rng.random_range(1..=64)];
            rng.fill_bytes(&mut data);
            let plan = ClogPlan::draw(&data);
            assert_eq!(ClogPlan::draw(&data), plan);
            if plan.is_empty() {
                empty += 1;
            } else if is_swizzle(plan.clogs()) {
                swizzles += 1;
            } else {
                plain += 1;
            }
        }
        // Half empty, a quarter each; a plain plan of 2 or 3 clogs has the
        // shape of a swizzle only by chance.
        assert!((1_800..2_200).contains(&empty), "{empty} empty");
        assert!((850..1_150).contains(&swizzles), "{swizzles} swizzles");
        assert!((850..1_150).contains(&plain), "{plain} plain");
    }

    /// The input of [`simplex_stalls_under_a_swizzle_until_the_last_release`].
    const SWIZZLE_INPUT: [u8; 2] = [2, 210];

    /// An all-honest Simplex network of four (f = 1) under the swizzle that
    /// [`SWIZZLE_INPUT`] draws: nodes 1, 2 and 3 clogged in both directions one
    /// after another, then released in the order 2, 1, 3. While more than f
    /// nodes are clogged no node finalizes; after the last release all do.
    #[test]
    fn simplex_stalls_under_a_swizzle_until_the_last_release() {
        let ms = Duration::from_millis;
        let plan = ClogPlan::draw(&SWIZZLE_INPUT);
        let clog = |node, start, length| Clog {
            node,
            dir: Dir::Both,
            start: ms(start),
            length: ms(length),
        };
        assert_eq!(
            plan.clogs(),
            [
                clog(45, 10_100, 7_400),
                clog(46, 11_600, 4_400),
                clog(47, 13_100, 5_900)
            ]
        );
        assert_eq!(release_order(plan.clogs()), vec![1, 0, 2]);
        // Two or more nodes are clogged from the second start to the second
        // release; the last release ends the swizzle.
        let (stalled, released, last) = (ms(11_600), ms(17_500), ms(19_000));
        Clogged { inner: (), plan }.run(|()| {
            deterministic::Runner::seeded(1).start(|mut context| async move {
                type P = SimplexCertificateMock;
                let mut input = FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
                input.configuration = N4F1C3;
                input.partition = Partition::Connected;
                input.degraded_network = false;
                // The attach comes at or after `origin`, so each check below
                // falls inside its window.
                let origin = context.current();
                let (oracle, participants, schemes, mut registrations) =
                    setup_network::<P>(&mut context, &input).await;
                let relay = Arc::new(block_relay::Relay::new());
                let mut reporters = Vec::new();
                for (i, validator) in participants.iter().enumerate() {
                    let (pending, recovered, resolver) = registrations.remove(validator).unwrap();
                    reporters.push(spawn_filtered_honest_validator::<P, _, _, _, _, _, _, _>(
                        context.child("validator").with_attribute("index", i),
                        &oracle,
                        &participants,
                        schemes[i].clone(),
                        validator.clone(),
                        P::elector(input.term_length, input.optimistic_views),
                        relay.clone(),
                        SECOND,
                        SECOND * 2,
                        input.mailbox_size,
                        input.forwarding,
                        pending,
                        recovered,
                        resolver,
                        CertifyChoice::Always,
                        input.handoff,
                        ReporterWiring::Solo,
                    ));
                }
                let mut finalized = Vec::new();
                for at in [stalled + SECOND, released - EARLY, last + SECOND * 10] {
                    context.sleep_until(origin + at).await;
                    let mut views = Vec::new();
                    for reporter in &mut reporters {
                        views.push(reporter.subscribe().await.0.get());
                    }
                    finalized.push(views);
                }
                let (before, during, after) = (&finalized[0], &finalized[1], &finalized[2]);
                assert!(before.iter().all(|view| *view > 0), "{finalized:?}");
                assert_eq!(before, during, "{finalized:?}");
                assert!(
                    after
                        .iter()
                        .all(|view| *view > before.iter().max().unwrap() + 1),
                    "{finalized:?}"
                );
            });
        });
        let calls: Vec<_> = log()
            .iter()
            .map(|(_, node, send, receive)| (*node, *send, *receive))
            .collect();
        assert_eq!(
            calls,
            vec![
                (1, true, true),
                (2, true, true),
                (3, true, true),
                (2, false, false),
                (1, false, false),
                (3, false, false)
            ]
        );
    }

    #[test]
    fn plan_reads_only_the_tail() {
        let mut rng = commonware_utils::test_rng();
        let mut empty = 0;
        for _ in 0..2_000 {
            let mut data = vec![0u8; rng.random_range(PLAN_TAIL_BYTES + 1..=200)];
            rng.fill_bytes(&mut data);
            let plan = ClogPlan::draw(&data);
            empty += usize::from(plan.is_empty());
            for clog in plan.clogs() {
                assert!(clog.length <= MAX_CLOG_LENGTH);
                assert!(clog.start.as_millis() % CLOG_STEP.as_millis() == 0);
                assert!(clog.length.as_millis() % CLOG_STEP.as_millis() == 0);
            }
            data[0] ^= 0xff;
            assert_eq!(ClogPlan::draw(&data), plan);
            let last = data.len() - 1;
            let other = data
                .iter()
                .enumerate()
                .map(|(i, byte)| if i == last { byte ^ 0xff } else { *byte })
                .collect::<Vec<_>>();
            let _ = ClogPlan::draw(&other);
        }
        assert!((800..1_200).contains(&empty), "{empty} empty plans");
    }

    #[test]
    fn empty_and_minimal_inputs_have_no_plan() {
        assert!(ClogPlan::draw(&[]).is_empty());
        assert_eq!(<FuzzInput as Arbitrary>::size_hint(0).0, 0);
        let empty = Clogged::<FuzzInput>::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
        assert!(empty.plan.is_empty());

        // An input type with a minimum size: every input of that size has the
        // empty plan, and every longer one has a clog.
        assert_eq!(<[u8; 4] as Arbitrary>::size_hint(0).0, 4);
        let mut rng = commonware_utils::test_rng();
        let mut longer = 0;
        for _ in 0..200 {
            let mut data = [0u8; 5];
            rng.fill_bytes(&mut data);
            let minimal = Clogged::<[u8; 4]>::arbitrary_take_rest(Unstructured::new(&data[..4]));
            assert!(minimal.unwrap().plan.is_empty());
            longer += usize::from(!Clogged::<[u8; 4]>::plan_of(&data).is_empty());
        }
        assert_eq!(longer, 200);
    }

    #[test]
    fn a_panicking_run_leaves_nothing_armed() {
        let plan = ClogPlan::new(vec![clog(3, Dir::Both, 1, 2)]);
        let panicked = std::panic::catch_unwind(|| {
            Clogged { inner: (), plan }.run(|()| {
                deterministic::Runner::seeded(1).start(|context| async move {
                    let _world = World::new(context, LINK).await;
                    assert!(super::armed() && clogged_run());
                    panic!("the run fails");
                })
            })
        });
        assert!(panicked.is_err());
        assert!(!super::armed());
        assert!(!clogged_run());
        // A later unwrapped run on this thread attaches nothing.
        assert_eq!(exchange(0, Mode::Wrapped), exchange(0, Mode::Raw));
    }
}
