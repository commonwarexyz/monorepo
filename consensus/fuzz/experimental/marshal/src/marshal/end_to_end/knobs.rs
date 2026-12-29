//! Run-wide engine knobs of the Marshal disrupter runs: the Simplex
//! [`KnobPlan`] every honest engine starts from, and the [`ProductionPlan`] of
//! the Marshal backfill resolver and, on the coding stack, of the shard
//! engine.
//!
//! A run that applies knobs arms a [`MarshalKnobPlan`] drawn from its runtime
//! tape through a stream of its own (each byte XOR [`MARSHAL_KNOBS_TAG`]), so
//! the input's own bytes and their decoding do not change; an empty tape
//! draws [`MarshalKnobPlan::DEFAULT`]. The engine knobs come from four bytes of
//! the stream, read as the Simplex knob extension reads its bytes
//! ([`KnobsExt::resolve`]), and [`KNOB_OVERRIDE_ENV`](commonware_consensus_fuzz_core::knobs::KNOB_OVERRIDE_ENV) then pins knobs of that
//! plan ([`KnobPlan::with_env_override`]). The production knobs come from the
//! next four bytes ([`ProductionPlan::draw`]). The per-node settings of a
//! compound run (`hetero.rs`) start from the engine knobs.
//!
//! Each production knob has a default, liveness-safe values and, for the
//! resolver timers and the shard peer buffer, aggressive values:
//!
//! | Knob | Default | Liveness-safe | Aggressive |
//! |---|---|---|---|
//! | `resolver_fetch_timeout` | 2 s | 1 s, 4 s | 100 ms |
//! | `resolver_fetch_retry_delay` | 100 ms | 50 ms, 250 ms | 1 s |
//! | `resolver_priority_requests` | false | true | - |
//! | `resolver_priority_responses` | false | true | - |
//! | `shard_peer_buffer_size` | 64 | 16, 128 | 2 |
//! | `shard_records` | 16 | floor, 32 | - |
//!
//! The record floor of an engine is `2 * (max(1, optimistic_views) + 2)` of
//! its own lookahead, the least the shard engine's configuration accepts. A
//! plan with an aggressive engine or production value makes its run
//! safety-only ([`MarshalKnobPlan::is_liveness_safe`]); a liveness-safe one
//! stretches the run's progress windows by its slowest timer
//! ([`MarshalKnobPlan::liveness_scale_pct`]). A run that applies no knobs
//! keeps [`MarshalKnobPlan::DEFAULT`] and fails when the override is set
//! ([`reject_override`](commonware_consensus_fuzz_core::knobs::reject_override)).

use super::input::MarshalDisrupterInput;
use commonware_codec::Codec;
use commonware_consensus::{
    CertifiableBlock,
    simplex::marshal::{coding::shards, resolver::p2p as resolver},
    types::{Epoch, TermLength, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    FUZZ_LOG_ENV,
    hetero::NodeConfig,
    knobs::{KnobMode, KnobPlan, KnobsExt, Pick},
    reach,
};
use commonware_cryptography::certificate;
use commonware_p2p::Blocker;
use commonware_parallel::Strategy;
use commonware_utils::{Array, FuzzRng, NonZeroDuration};
use rand::RngExt as _;
use std::{cell::Cell, fmt, num::NonZeroUsize, time::Duration};

/// Mixed into every byte of the runtime tape for the knob plan.
pub const MARSHAL_KNOBS_TAG: u8 = 0x44;

/// A run with changed production knobs, every one liveness-safe.
pub const PRODUCTION_SAFE: &str = "marshal_production_knobs_safe";

/// A run with an aggressive production knob: it checks safety only.
pub const PRODUCTION_AGGRESSIVE: &str = "marshal_production_knobs_aggressive";

/// A run with a changed resolver knob.
pub const RESOLVER_KNOBS: &str = "marshal_resolver_knobs";

/// A run with a changed shard knob.
pub const SHARD_KNOBS: &str = "marshal_shard_knobs";

/// The number of production knobs.
const PRODUCTION_COUNT: usize = 6;

/// The resolver knobs: the first ones of [`ProductionKnob::ALL`].
const RESOLVER_COUNT: usize = 4;

/// The stack whose production knobs a plan draws.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stack {
    /// The standard stack: the resolver knobs.
    Standard,
    /// The coding stack: the resolver and the shard knobs.
    Coding,
}

impl Stack {
    /// The production knobs of the stack, in registry order.
    pub fn knobs(self) -> &'static [ProductionKnob] {
        static ALL: [ProductionKnob; PRODUCTION_COUNT] = ProductionKnob::ALL;
        match self {
            Self::Standard => &ALL[..RESOLVER_COUNT],
            Self::Coding => &ALL,
        }
    }
}

/// One setting of the Marshal backfill resolver or of the coding shard
/// engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProductionKnob {
    /// How long the resolver waits for a peer to answer a fetch.
    FetchTimeout,
    /// How long the resolver waits before it retries an unresolved fetch.
    FetchRetryDelay,
    /// Whether the resolver sends its requests at priority.
    PriorityRequests,
    /// Whether the resolver sends its responses at priority.
    PriorityResponses,
    /// The shards the shard engine buffers per peer before it knows their
    /// commitment.
    PeerBufferSize,
    /// The commitment records the shard engine keeps.
    Records,
}

impl ProductionKnob {
    /// Every production knob, in registry order: the resolver knobs, then the
    /// shard knobs.
    pub const ALL: [Self; PRODUCTION_COUNT] = [
        Self::FetchTimeout,
        Self::FetchRetryDelay,
        Self::PriorityRequests,
        Self::PriorityResponses,
        Self::PeerBufferSize,
        Self::Records,
    ];

    /// The name of the knob in a knob vector.
    pub const fn name(self) -> &'static str {
        match self {
            Self::FetchTimeout => "resolver_fetch_timeout",
            Self::FetchRetryDelay => "resolver_fetch_retry_delay",
            Self::PriorityRequests => "resolver_priority_requests",
            Self::PriorityResponses => "resolver_priority_responses",
            Self::PeerBufferSize => "shard_peer_buffer_size",
            Self::Records => "shard_records",
        }
    }

    /// Whether the knob is a shard engine setting.
    pub const fn is_shard(self) -> bool {
        matches!(self, Self::PeerBufferSize | Self::Records)
    }

    /// The number of liveness-safe and of aggressive values of the knob.
    pub const fn counts(self) -> (u8, u8) {
        const fn of<T>(row: &Row<T>) -> (u8, u8) {
            (row.safe.len() as u8, row.aggressive.len() as u8)
        }
        match self {
            Self::FetchTimeout => of(&FETCH_TIMEOUT),
            Self::FetchRetryDelay => of(&FETCH_RETRY_DELAY),
            Self::PriorityRequests | Self::PriorityResponses => of(&PRIORITY),
            Self::PeerBufferSize => of(&PEER_BUFFER_SIZE),
            Self::Records => of(&RECORDS),
        }
    }

    /// The value `pick` gives the knob.
    ///
    /// # Panics
    ///
    /// Panics if `pick` is outside the knob's tables, is unlisted or is
    /// planted: a production knob has no planted value.
    pub fn value(self, pick: Pick) -> ProductionValue {
        match self {
            Self::FetchTimeout => ProductionValue::Time(FETCH_TIMEOUT.get(pick)),
            Self::FetchRetryDelay => ProductionValue::Time(FETCH_RETRY_DELAY.get(pick)),
            Self::PriorityRequests | Self::PriorityResponses => {
                ProductionValue::Switch(PRIORITY.get(pick))
            }
            Self::PeerBufferSize => ProductionValue::Count(PEER_BUFFER_SIZE.get(pick)),
            Self::Records => ProductionValue::Records(RECORDS.get(pick)),
        }
    }
}

impl fmt::Display for ProductionKnob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The commitment records of a shard engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Records {
    /// The least its configuration accepts, from its own lookahead
    /// ([`record_floor`]).
    Floor,
    /// A fixed count.
    Count(NonZeroUsize),
}

/// The value of one production knob. Its [`fmt::Display`] text holds no
/// space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProductionValue {
    /// A timer.
    Time(Duration),
    /// A switch.
    Switch(bool),
    /// A count.
    Count(NonZeroUsize),
    /// The commitment records.
    Records(Records),
}

impl fmt::Display for ProductionValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Time(duration) => write!(f, "{}ms", duration.as_millis()),
            Self::Switch(on) => write!(f, "{on}"),
            Self::Count(count) | Self::Records(Records::Count(count)) => write!(f, "{count}"),
            Self::Records(Records::Floor) => f.write_str("floor"),
        }
    }
}

/// The least number of commitment records a shard engine of lookahead
/// `optimistic_views` accepts: `2 * (max(1, optimistic_views) + 2)`.
pub fn record_floor(optimistic_views: ViewDelta) -> NonZeroUsize {
    let views = usize::try_from(optimistic_views.get().max(1)).expect("a lookahead fits usize");
    NonZeroUsize::new(2 * (views + 2)).expect("the floor is nonzero")
}

/// The registry row of one production knob.
struct Row<T: 'static> {
    default: T,
    safe: &'static [T],
    aggressive: &'static [T],
}

impl<T: Copy> Row<T> {
    fn get(&self, pick: Pick) -> T {
        match pick {
            Pick::Default => self.default,
            Pick::Safe(index) => self.safe[usize::from(index)],
            Pick::Aggressive(index) => self.aggressive[usize::from(index)],
            Pick::Unlisted(_) | Pick::Planted(_) => panic!("a value outside the row"),
        }
    }
}

const fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

const fn nz(count: usize) -> NonZeroUsize {
    match NonZeroUsize::new(count) {
        Some(count) => count,
        None => panic!("a nonzero count"),
    }
}

// The defaults are the values every stack of the harness gives its resolver
// and its shard engine.
const FETCH_TIMEOUT: Row<Duration> = Row {
    default: ms(2_000),
    safe: &[ms(1_000), ms(4_000)],
    // About two round trips on a harness link under a full block.
    aggressive: &[ms(100)],
};

const FETCH_RETRY_DELAY: Row<Duration> = Row {
    default: ms(100),
    safe: &[ms(50), ms(250)],
    aggressive: &[ms(1_000)],
};

const PRIORITY: Row<bool> = Row {
    default: false,
    safe: &[true],
    aggressive: &[],
};

const PEER_BUFFER_SIZE: Row<NonZeroUsize> = Row {
    default: nz(64),
    safe: &[nz(16), nz(128)],
    // Fewer shards than a node can trail its peers by: the engine evicts
    // shards before their commitment arrives.
    aggressive: &[nz(2)],
};

const RECORDS: Row<Records> = Row {
    default: Records::Count(super::coding_stack::SHARD_RECORDS),
    safe: &[Records::Floor, Records::Count(nz(32))],
    aggressive: &[],
};

/// The production knob values of a run: one [`Pick`] per knob.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProductionPlan {
    picks: [Pick; PRODUCTION_COUNT],
}

impl ProductionPlan {
    /// Every knob at its default.
    pub const DEFAULT: Self = Self {
        picks: [Pick::Default; PRODUCTION_COUNT],
    };

    /// The plan with `knob` at `pick`.
    ///
    /// # Panics
    ///
    /// Panics if `pick` is outside the knob's tables, is unlisted or is
    /// planted.
    pub fn with(mut self, knob: ProductionKnob, pick: Pick) -> Self {
        let _ = knob.value(pick);
        self.picks[knob as usize] = pick;
        self
    }

    /// The pick of `knob`.
    pub const fn pick(&self, knob: ProductionKnob) -> Pick {
        self.picks[knob as usize]
    }

    /// The value of `knob`.
    pub fn value(&self, knob: ProductionKnob) -> ProductionValue {
        knob.value(self.pick(knob))
    }

    /// The knobs that do not hold their default, in registry order.
    pub fn changed(&self) -> impl Iterator<Item = ProductionKnob> + '_ {
        ProductionKnob::ALL
            .into_iter()
            .filter(|knob| self.pick(*knob) != Pick::Default)
    }

    /// Whether every knob holds its default.
    pub fn is_default(&self) -> bool {
        self.changed().next().is_none()
    }

    /// Whether no knob holds an aggressive value.
    pub fn is_liveness_safe(&self) -> bool {
        !self
            .picks
            .iter()
            .any(|pick| matches!(pick, Pick::Aggressive(_)))
    }

    /// The class of the plan: `aggressive`, `default` or `liveness_safe`.
    fn class(&self) -> &'static str {
        if !self.is_liveness_safe() {
            "aggressive"
        } else if self.is_default() {
            "default"
        } else {
            "liveness_safe"
        }
    }

    fn time(&self, knob: ProductionKnob) -> Duration {
        match self.value(knob) {
            ProductionValue::Time(duration) => duration,
            _ => unreachable!("a timer knob"),
        }
    }

    fn switch(&self, knob: ProductionKnob) -> bool {
        match self.value(knob) {
            ProductionValue::Switch(on) => on,
            _ => unreachable!("a switch knob"),
        }
    }

    /// The resolver's fetch timeout.
    pub fn fetch_timeout(&self) -> Duration {
        self.time(ProductionKnob::FetchTimeout)
    }

    /// The resolver's fetch retry delay.
    pub fn fetch_retry_delay(&self) -> Duration {
        self.time(ProductionKnob::FetchRetryDelay)
    }

    /// Whether the resolver sends its requests at priority.
    pub fn priority_requests(&self) -> bool {
        self.switch(ProductionKnob::PriorityRequests)
    }

    /// Whether the resolver sends its responses at priority.
    pub fn priority_responses(&self) -> bool {
        self.switch(ProductionKnob::PriorityResponses)
    }

    /// The shard engine's peer buffer.
    pub fn peer_buffer_size(&self) -> NonZeroUsize {
        match self.value(ProductionKnob::PeerBufferSize) {
            ProductionValue::Count(count) => count,
            _ => unreachable!("a count knob"),
        }
    }

    /// The commitment records of a shard engine of lookahead
    /// `optimistic_views`.
    pub fn records(&self, optimistic_views: ViewDelta) -> NonZeroUsize {
        match self.value(ProductionKnob::Records) {
            ProductionValue::Records(Records::Floor) => record_floor(optimistic_views),
            ProductionValue::Records(Records::Count(count)) => count,
            _ => unreachable!("the records knob"),
        }
    }

    /// The factor, in percent, by which a liveness-safe plan stretches the
    /// progress windows of a run: the larger ratio of the fetch timeout and
    /// the fetch retry delay to their defaults, rounded up, and at least 100.
    /// A plan that is not liveness-safe gets 100.
    pub fn liveness_scale_pct(&self) -> u32 {
        if !self.is_liveness_safe() {
            return 100;
        }
        let ratio = |value: Duration, default: Duration| {
            let pct = (value.as_millis() * 100).div_ceil(default.as_millis());
            u32::try_from(pct).expect("a registry ratio fits u32")
        };
        ratio(self.fetch_timeout(), FETCH_TIMEOUT.default)
            .max(ratio(self.fetch_retry_delay(), FETCH_RETRY_DELAY.default))
            .max(100)
    }

    /// The plan of the four `raw` bytes for `stack`, laid out as the Simplex
    /// knob extension's ([`KnobsExt`]): byte 0 selects the mode
    /// ([`KnobsExt::mode`]) and the number of knobs it changes
    /// ([`KnobsExt::count`]), and each of bytes 1 to 3 is the slot of one
    /// knob. Slot `i` picks its knob among the stack's knobs the earlier
    /// slots left, in registry order, by its low four bits modulo their
    /// number, and its value by its high four bits modulo the number of
    /// values it picks from. A liveness-safe slot picks a liveness-safe
    /// value. The first slot of an aggressive plan picks among the stack's
    /// knobs with aggressive values and picks an aggressive value; its later
    /// slots pick among the liveness-safe and then the aggressive values of
    /// their knob.
    pub fn draw(raw: [u8; 4], stack: Stack) -> Self {
        let ext = KnobsExt { raw };
        let mut plan = Self::DEFAULT;
        let aggressive = match ext.mode() {
            KnobMode::Mild => return plan,
            KnobMode::LivenessSafe => false,
            KnobMode::Aggressive => true,
        };
        let mut free: Vec<ProductionKnob> = stack.knobs().to_vec();
        for (slot, byte) in raw[1..=ext.count()].iter().enumerate() {
            let (knob_selector, value) = (byte & 0x0f, byte >> 4);
            let first = aggressive && slot == 0;
            let among: Vec<usize> = (0..free.len())
                .filter(|at| !first || free[*at].counts().1 > 0)
                .collect();
            let knob = free.remove(among[usize::from(knob_selector) % among.len()]);
            let (safe, risky) = knob.counts();
            let pick = if first {
                Pick::Aggressive(value % risky)
            } else if aggressive {
                let index = value % (safe + risky);
                if index < safe {
                    Pick::Safe(index)
                } else {
                    Pick::Aggressive(index - safe)
                }
            } else {
                Pick::Safe(value % safe)
            };
            plan = plan.with(knob, pick);
        }
        plan
    }
}

/// The production knob vector: the class, then every knob's value in
/// registry order, as `production=default[resolver_fetch_timeout=2000ms,...]`.
/// It holds no space.
impl fmt::Display for ProductionPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "production={}[", self.class())?;
        for (index, knob) in ProductionKnob::ALL.into_iter().enumerate() {
            if index > 0 {
                f.write_str(",")?;
            }
            write!(f, "{knob}={}", self.value(knob))?;
        }
        f.write_str("]")
    }
}

/// The run-wide knobs of a Marshal run: the engine knobs every honest engine
/// starts from and the production knobs of every honest resolver and shard
/// engine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MarshalKnobPlan {
    /// The engine knobs.
    pub knobs: KnobPlan,
    /// The production knobs.
    pub production: ProductionPlan,
}

impl MarshalKnobPlan {
    /// Every knob at its default.
    pub const DEFAULT: Self = Self {
        knobs: KnobPlan::DEFAULT,
        production: ProductionPlan::DEFAULT,
    };

    /// The plan of a run of `stack` over the runtime tape `tape`: the
    /// defaults for the empty tape; else the engine knobs from four bytes of
    /// a stream over `tape` XOR [`MARSHAL_KNOBS_TAG`] ([`KnobsExt::resolve`])
    /// and the production knobs from its next four ([`ProductionPlan::draw`]).
    /// [`KNOB_OVERRIDE_ENV`](commonware_consensus_fuzz_core::knobs::KNOB_OVERRIDE_ENV) then pins engine knobs of the plan
    /// ([`KnobPlan::with_env_override`]).
    ///
    /// # Panics
    ///
    /// As [`KnobPlan::with_env_override`].
    pub fn draw(tape: &[u8], stack: Stack) -> Self {
        let drawn = if tape.is_empty() {
            Self::DEFAULT
        } else {
            let mut stream =
                FuzzRng::new(tape.iter().map(|byte| byte ^ MARSHAL_KNOBS_TAG).collect());
            let engine = KnobsExt {
                raw: stream.random(),
            };
            Self {
                knobs: engine.resolve(),
                production: ProductionPlan::draw(stream.random(), stack),
            }
        };
        Self {
            knobs: drawn.knobs.with_env_override(),
            ..drawn
        }
    }

    /// Whether every engine and production knob is liveness-safe: then the
    /// run keeps its liveness checks, in windows stretched by
    /// [`Self::liveness_scale_pct`].
    pub fn is_liveness_safe(&self) -> bool {
        self.knobs.is_liveness_safe() && self.production.is_liveness_safe()
    }

    /// The factor, in percent, by which a liveness-safe plan stretches the
    /// progress windows of a run: the larger of
    /// [`KnobPlan::liveness_scale_pct`] and
    /// [`ProductionPlan::liveness_scale_pct`]; 100 for a plan that is not
    /// liveness-safe.
    pub fn liveness_scale_pct(&self) -> u32 {
        if !self.is_liveness_safe() {
            return 100;
        }
        self.knobs
            .liveness_scale_pct()
            .max(self.production.liveness_scale_pct())
    }

    /// Records the run's changed knobs: the engine knobs as the Simplex runs
    /// record them ([`reach::record_knobs`]), the production knobs by class,
    /// and whether a resolver or a shard knob changed.
    pub fn record(&self) {
        reach::record_knobs(&self.knobs);
        let production = &self.production;
        if production.is_default() {
            return;
        }
        reach::record(if production.is_liveness_safe() {
            PRODUCTION_SAFE
        } else {
            PRODUCTION_AGGRESSIVE
        });
        if production.changed().any(|knob| !knob.is_shard()) {
            reach::record(RESOLVER_KNOBS);
        }
        if production.changed().any(ProductionKnob::is_shard) {
            reach::record(SHARD_KNOBS);
        }
    }
}

/// The engine knob vector, then the production knob vector.
impl fmt::Display for MarshalKnobPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.knobs, self.production)
    }
}

/// A run's armed plan, with the term length and the run's own settings of
/// its engines, from which the shard knobs resolve ([`shard_records`]).
#[derive(Clone, Copy)]
struct Run {
    plan: MarshalKnobPlan,
    term_length: TermLength,
    base: NodeConfig,
}

thread_local! {
    // Thread-local as the other run-scoped plans: the deterministic runtime
    // runs every task of a run, and so builds every engine, on the thread
    // that started it.
    static ARMED: Cell<Option<Run>> = const { Cell::new(None) };
    static FORCED: Cell<Option<MarshalKnobPlan>> = const { Cell::new(None) };
}

/// Restores the plan armed before its [`arm`] when dropped. Dropped by a
/// panic without [`FUZZ_LOG_ENV`], it prints a plan that is not the default,
/// so the failure names it.
#[must_use = "the plan is disarmed when the guard drops"]
pub(crate) struct Armed(Option<Run>);

impl Drop for Armed {
    fn drop(&mut self) {
        let plan = armed();
        if std::thread::panicking()
            && std::env::var_os(FUZZ_LOG_ENV).is_none()
            && plan != MarshalKnobPlan::DEFAULT
        {
            eprintln!("marshal knobs: {plan}");
        }
        ARMED.set(self.0);
    }
}

/// Arms the knob plan of a run of `input` on `stack` over its runtime tape
/// ([`MarshalKnobPlan::draw`]), or the forced plan ([`force`]), until the
/// returned guard drops. With [`FUZZ_LOG_ENV`] set it prints the plan.
pub(crate) fn arm(input: &MarshalDisrupterInput, stack: Stack) -> Armed {
    let plan = FORCED
        .get()
        .unwrap_or_else(|| MarshalKnobPlan::draw(&input.raw_bytes, stack));
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("marshal knobs: {plan}");
    }
    let base = NodeConfig {
        knobs: plan.knobs,
        optimistic_views: input.optimistic_views,
        forwarding: input.forwarding,
        handoff: input.handoff,
    };
    Armed(ARMED.replace(Some(Run {
        plan,
        term_length: input.term_length,
        base,
    })))
}

/// The plan armed on this thread, or [`MarshalKnobPlan::DEFAULT`]: a run that
/// applies no knobs runs every engine, resolver and shard engine at the
/// defaults.
pub fn armed() -> MarshalKnobPlan {
    ARMED.get().map_or(MarshalKnobPlan::DEFAULT, |run| run.plan)
}

/// The commitment records of every shard engine of the run armed on this
/// thread: [`ProductionPlan::records`] at the largest lookahead of the run's
/// own settings and of any honest engine under the armed per-node settings
/// (`hetero.rs`), so the floor holds for each; the default without a plan.
pub(crate) fn shard_records() -> NonZeroUsize {
    ARMED
        .get()
        .map_or(super::coding_stack::SHARD_RECORDS, |run| {
            let views = super::hetero::armed().largest_lookahead(run.term_length, run.base);
            run.plan.production.records(views)
        })
}

/// Restores what arms returned before its [`force`] when dropped.
#[must_use = "the forced plan is lifted when the guard drops"]
pub struct Forced(Option<MarshalKnobPlan>);

impl Drop for Forced {
    fn drop(&mut self) {
        FORCED.set(self.0);
    }
}

/// Makes every runner's arm (`arm`) on this thread arm `plan` until the
/// returned guard drops, for tests and triage: a run that applies knobs then
/// runs `plan` whatever its tape, and a run that applies none is unchanged.
pub fn force(plan: MarshalKnobPlan) -> Forced {
    Forced(FORCED.replace(Some(plan)))
}

/// `config`, the configuration of a Marshal backfill resolver, as the run
/// builds it; under test, recorded (`tap`).
pub(crate) fn resolver_config<N, C, B>(
    config: resolver::Config<N, C, B>,
) -> resolver::Config<N, C, B>
where
    N: Array,
    C: commonware_p2p::Provider<Name = N>,
    B: Blocker<Name = N>,
{
    #[cfg(test)]
    tap::record(tap::Built::Resolver {
        fetch_timeout: config.fetch_timeout.get(),
        fetch_retry_delay: config.fetch_retry_delay,
        priority_requests: config.priority_requests,
        priority_responses: config.priority_responses,
    });
    config
}

/// `config`, the configuration of a coding shard engine, as the run builds
/// it; under test, recorded (`tap`).
pub(crate) fn shards_config<N, S, X, D, B, T>(
    config: shards::Config<N, S, X, D, B, T>,
) -> shards::Config<N, S, X, D, B, T>
where
    N: Array,
    S: certificate::Provider<Scope = Epoch>,
    X: Blocker<Name = N>,
    D: commonware_p2p::Provider<Name = N>,
    B: CertifiableBlock + Codec,
    T: Strategy,
{
    #[cfg(test)]
    tap::record(tap::Built::Shards {
        peer_buffer_size: config.peer_buffer_size,
        records: config.records,
    });
    config
}

/// `timeout`, the leader timeout of a Simplex engine, as the run builds it;
/// under test, recorded (`tap`).
pub(crate) fn leader_timeout(timeout: NonZeroDuration) -> NonZeroDuration {
    #[cfg(test)]
    tap::record(tap::Built::Engine {
        leader_timeout: timeout.get(),
    });
    timeout
}

/// What the engines, resolvers and shard engines of a run on this thread are
/// built with: the values their configurations hold.
#[cfg(test)]
pub(crate) mod tap {
    use std::{cell::RefCell, num::NonZeroUsize, time::Duration};

    /// The knob values of one built configuration.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Built {
        /// A Simplex engine.
        Engine { leader_timeout: Duration },
        /// A Marshal backfill resolver.
        Resolver {
            fetch_timeout: Duration,
            fetch_retry_delay: Duration,
            priority_requests: bool,
            priority_responses: bool,
        },
        /// A coding shard engine.
        Shards {
            peer_buffer_size: NonZeroUsize,
            records: NonZeroUsize,
        },
    }

    thread_local! {
        static BUILT: RefCell<Option<Vec<Built>>> = const { RefCell::new(None) };
    }

    pub(super) fn record(built: Built) {
        BUILT.with_borrow_mut(|tapped| {
            if let Some(tapped) = tapped {
                tapped.push(built);
            }
        });
    }

    /// Restores the record taken before its [`built`] when dropped.
    struct Taking(Option<Vec<Built>>);

    impl Drop for Taking {
        fn drop(&mut self) {
            BUILT.set(self.0.take());
        }
    }

    /// Runs `run` and returns every configuration it built, in order.
    pub(crate) fn built(run: impl FnOnce()) -> Vec<Built> {
        let outer = Taking(BUILT.replace(Some(Vec::new())));
        run();
        let built = BUILT.replace(None).expect("the record of this run");
        drop(outer);
        built
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            HeightOffset,
            app::ApplicationChoice,
            coding_stack::SHARD_RECORDS,
            hetero::{self, Settings},
            input::LAST_VALIDATOR,
            invariants::Liveness,
        },
        *,
    };
    use commonware_consensus::{Handoff, simplex::ForwardPolicy};
    use commonware_consensus_fuzz_core::{
        SimplexCertificateMock,
        knobs::{KNOB_OVERRIDE_ENV, Knob, KnobOverride},
        strategy::StrategyChoice,
        utils::Partition,
    };
    use std::{collections::HashSet, process::Command};

    fn input(raw_bytes: Vec<u8>, optimistic_views: u64) -> MarshalDisrupterInput {
        MarshalDisrupterInput {
            raw_bytes,
            required_containers: 3,
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::new(optimistic_views),
            handoff: Handoff::Wait,
            height_offset: HeightOffset::Zero,
            application: ApplicationChoice::AlwaysAccept,
            degraded_network: false,
            degraded_victim: LAST_VALIDATOR,
            partition: Partition::Connected,
            strategy: StrategyChoice::AnyScope,
            forwarding: ForwardPolicy::Disabled,
        }
    }

    /// Every pick of `knob` a plan can draw.
    fn picks(knob: ProductionKnob) -> Vec<Pick> {
        let (safe, aggressive) = knob.counts();
        (0..safe)
            .map(Pick::Safe)
            .chain((0..aggressive).map(Pick::Aggressive))
            .collect()
    }

    /// The empty tape, the empty input's, draws every default on both
    /// stacks, and an unarmed thread reads the defaults.
    #[test]
    fn the_empty_tape_draws_the_defaults() {
        for stack in [Stack::Standard, Stack::Coding] {
            assert_eq!(MarshalKnobPlan::draw(&[], stack), MarshalKnobPlan::DEFAULT);
        }
        assert_eq!(armed(), MarshalKnobPlan::DEFAULT);
        assert_eq!(shard_records(), SHARD_RECORDS);
    }

    /// The defaults are the resolver and shard engine settings of a run that
    /// arms no plan.
    #[test]
    fn the_defaults_are_the_stack_values() {
        let plan = ProductionPlan::DEFAULT;
        assert_eq!(plan.fetch_timeout(), Duration::from_secs(2));
        assert_eq!(plan.fetch_retry_delay(), Duration::from_millis(100));
        assert!(!plan.priority_requests());
        assert!(!plan.priority_responses());
        assert_eq!(plan.peer_buffer_size().get(), 64);
        for views in 0..=4 {
            assert_eq!(plan.records(ViewDelta::new(views)), SHARD_RECORDS);
        }
        assert_eq!(plan.liveness_scale_pct(), 100);
        assert!(plan.is_liveness_safe() && plan.is_default());
    }

    /// The record floor is the least the shard engine's configuration
    /// accepts: `2 * (max(1, optimistic_views) + 2)`.
    #[test]
    fn the_record_floor_follows_the_lookahead() {
        for (views, floor) in [(0, 6), (1, 6), (2, 8), (3, 10), (4, 12)] {
            assert_eq!(record_floor(ViewDelta::new(views)).get(), floor);
        }
    }

    /// Over every mode and count byte and every first slot: the mild modes
    /// keep the defaults, the liveness-safe ones change as many knobs as the
    /// count selects to liveness-safe values, the aggressive ones change the
    /// first to an aggressive value; the standard stack keeps the shard
    /// knobs; no drawn record count is below the floor; and every value of
    /// every knob of the stack is drawn.
    #[test]
    fn the_draw_reaches_every_value_and_keeps_the_record_floor() {
        for stack in [Stack::Standard, Stack::Coding] {
            let mut seen = HashSet::new();
            for mode in 0..=u8::MAX {
                for first in 0..=u8::MAX {
                    for rest in [0x00, 0x5a, 0xf3] {
                        let raw = [mode, first, rest, rest.rotate_left(4)];
                        let ext = KnobsExt { raw };
                        let plan = ProductionPlan::draw(raw, stack);
                        match ext.mode() {
                            KnobMode::Mild => assert!(plan.is_default(), "{raw:?}"),
                            KnobMode::LivenessSafe => {
                                assert!(plan.is_liveness_safe(), "{raw:?}");
                                assert_eq!(plan.changed().count(), ext.count(), "{raw:?}");
                            }
                            KnobMode::Aggressive => {
                                assert!(!plan.is_liveness_safe(), "{raw:?}");
                                assert_eq!(plan.changed().count(), ext.count(), "{raw:?}");
                            }
                        }
                        if stack == Stack::Standard {
                            assert!(!plan.changed().any(ProductionKnob::is_shard), "{raw:?}");
                        }
                        for views in 0..=4 {
                            let views = ViewDelta::new(views);
                            assert!(plan.records(views) >= record_floor(views), "{raw:?}");
                        }
                        let pct = plan.liveness_scale_pct();
                        assert!((100..=250).contains(&pct), "{raw:?}: {pct}");
                        seen.extend(plan.changed().map(|knob| (knob, plan.pick(knob))));
                    }
                }
            }
            let every: HashSet<_> = stack
                .knobs()
                .iter()
                .flat_map(|knob| picks(*knob).into_iter().map(|pick| (*knob, pick)))
                .collect();
            assert_eq!(seen, every, "{stack:?}");
        }
    }

    /// A liveness-safe plan stretches the windows by its slowest timer; an
    /// aggressive one keeps them and checks safety only.
    #[test]
    fn the_scale_follows_the_slowest_timer() {
        let with = |knob, pick| ProductionPlan::DEFAULT.with(knob, pick);
        let timeout = ProductionKnob::FetchTimeout;
        let retry = ProductionKnob::FetchRetryDelay;
        assert_eq!(with(timeout, Pick::Safe(0)).liveness_scale_pct(), 100);
        assert_eq!(with(timeout, Pick::Safe(1)).liveness_scale_pct(), 200);
        assert_eq!(with(retry, Pick::Safe(0)).liveness_scale_pct(), 100);
        assert_eq!(with(retry, Pick::Safe(1)).liveness_scale_pct(), 250);
        let both = with(timeout, Pick::Safe(1)).with(retry, Pick::Safe(1));
        assert_eq!(both.liveness_scale_pct(), 250);
        for knob in [timeout, retry, ProductionKnob::PeerBufferSize] {
            let plan = with(knob, Pick::Aggressive(0));
            assert!(!plan.is_liveness_safe(), "{knob}");
            assert_eq!(plan.liveness_scale_pct(), 100, "{knob}");
        }
        let engine = MarshalKnobPlan {
            knobs: KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Aggressive(0)),
            production: with(timeout, Pick::Safe(1)),
        };
        assert!(!engine.is_liveness_safe());
        assert_eq!(engine.liveness_scale_pct(), 100);
    }

    /// The knob vector names every production knob and holds no space.
    #[test]
    fn the_vector_names_every_knob() {
        let plan = ProductionPlan::DEFAULT
            .with(ProductionKnob::Records, Pick::Safe(0))
            .with(ProductionKnob::FetchTimeout, Pick::Safe(1));
        let text = plan.to_string();
        assert!(text.starts_with("production=liveness_safe["), "{text}");
        assert!(!text.contains(' '), "{text}");
        for knob in ProductionKnob::ALL {
            assert!(text.contains(knob.name()), "{text}");
        }
        assert!(text.contains("resolver_fetch_timeout=4000ms"), "{text}");
        assert!(text.contains("shard_records=floor"), "{text}");
        assert!(
            ProductionPlan::DEFAULT
                .to_string()
                .starts_with("production=default[")
        );
    }

    /// An armed plan reaches the run's settings: the engines start from its
    /// knobs, an aggressive production knob makes the run safety-only, a
    /// liveness-safe one stretches its windows, and the records follow the
    /// run's lookahead. Disarmed, the thread reads the defaults again.
    #[test]
    fn an_armed_plan_reaches_the_run_settings() {
        let run = input(vec![7; 64], 2);
        let base = || hetero::base(&run);
        let mode = Liveness::mode(run.handoff, run.optimistic_views, run.term_length);
        let liveness = || Settings::OFF.liveness(mode, run.term_length, base());
        let pct = || Settings::OFF.window_scale(run.term_length, base()).pct();

        let safe = MarshalKnobPlan {
            knobs: KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Safe(0)),
            production: ProductionPlan::DEFAULT
                .with(ProductionKnob::FetchRetryDelay, Pick::Safe(1))
                .with(ProductionKnob::Records, Pick::Safe(0)),
        };
        {
            let _forced = force(safe);
            let _armed = arm(&run, Stack::Coding);
            assert_eq!(armed(), safe);
            assert_eq!(base().knobs, safe.knobs);
            assert_eq!(liveness(), Liveness::Checked);
            assert_eq!(safe.liveness_scale_pct(), 250);
            assert_eq!(pct(), safe.liveness_scale_pct());
            assert_eq!(shard_records(), record_floor(run.optimistic_views));
        }
        assert_eq!(armed(), MarshalKnobPlan::DEFAULT);

        for (knob, stack) in [
            (ProductionKnob::FetchTimeout, Stack::Standard),
            (ProductionKnob::PeerBufferSize, Stack::Coding),
        ] {
            let aggressive = MarshalKnobPlan {
                knobs: KnobPlan::DEFAULT,
                production: ProductionPlan::DEFAULT.with(knob, Pick::Aggressive(0)),
            };
            let _forced = force(aggressive);
            let _armed = arm(&run, stack);
            assert_eq!(liveness(), Liveness::SafetyOnly, "{knob}");
            assert_eq!(pct(), 100, "{knob}");
        }
        assert_eq!(armed(), MarshalKnobPlan::DEFAULT);
        assert_eq!(liveness(), Liveness::Checked);
        assert_eq!(pct(), 100);
    }

    /// A liveness-safe plan with every knob changed: a leader timeout of its
    /// own, the largest resolver timers, both priority switches, the smallest
    /// peer buffer and the largest record count.
    fn every_knob_changed() -> MarshalKnobPlan {
        MarshalKnobPlan {
            knobs: KnobPlan::DEFAULT.with(Knob::LeaderTimeout, Pick::Safe(1)),
            production: ProductionPlan::DEFAULT
                .with(ProductionKnob::FetchTimeout, Pick::Safe(1))
                .with(ProductionKnob::FetchRetryDelay, Pick::Safe(1))
                .with(ProductionKnob::PriorityRequests, Pick::Safe(0))
                .with(ProductionKnob::PriorityResponses, Pick::Safe(0))
                .with(ProductionKnob::PeerBufferSize, Pick::Safe(0))
                .with(ProductionKnob::Records, Pick::Safe(1)),
        }
    }

    /// Runs `run` under `plan` and checks what it built: at least one engine
    /// and one resolver, and a shard engine on the coding stack, each holding
    /// the plan's values, and the reach labels of the plan's resolver and
    /// shard knobs.
    fn check_built(name: &str, plan: MarshalKnobPlan, stack: Stack, run: impl FnOnce()) {
        let production = plan.production;
        let engine = tap::Built::Engine {
            leader_timeout: plan.knobs.leader_timeout(),
        };
        let resolver = tap::Built::Resolver {
            fetch_timeout: production.fetch_timeout(),
            fetch_retry_delay: production.fetch_retry_delay(),
            priority_requests: production.priority_requests(),
            priority_responses: production.priority_responses(),
        };
        let shards = tap::Built::Shards {
            peer_buffer_size: production.peer_buffer_size(),
            records: production.records(ViewDelta::zero()),
        };
        reach::reset();
        let built = {
            let _forced = force(plan);
            tap::built(run)
        };
        let mut expected = vec![engine, resolver];
        if stack == Stack::Coding {
            expected.push(shards);
        }
        for want in &expected {
            assert!(
                built.iter().any(|got| got == want),
                "{name}: built no {want:?}: {built:?}"
            );
        }
        for got in &built {
            assert!(expected.contains(got), "{name}: built {got:?} under {plan}");
        }
        assert!(reach::count(RESOLVER_KNOBS) > 0, "{name}");
        assert_eq!(
            reach::count(SHARD_KNOBS) > 0,
            stack == Stack::Coding,
            "{name}"
        );
        reach::reset();
    }

    /// Every engine, resolver and shard engine of a disrupter or multi-epoch
    /// run on either stack is built with the armed plan's values: the leader
    /// timeout of `config::Config`, the timers and switches of
    /// `resolver::Config` and the counts of `shards::Config`.
    #[test]
    fn every_built_configuration_takes_the_armed_plan() {
        use super::super::framing::FramedMultiEpoch;
        use crate::marshal::{
            fuzz_marshal_coding_disrupter, fuzz_marshal_coding_multi_epoch,
            fuzz_marshal_standard_disrupter, fuzz_marshal_standard_multi_epoch,
        };
        type Mock = SimplexCertificateMock;
        let plan = every_knob_changed();
        let standard = MarshalKnobPlan {
            production: ProductionPlan {
                picks: [
                    plan.production.picks[0],
                    plan.production.picks[1],
                    plan.production.picks[2],
                    plan.production.picks[3],
                    Pick::Default,
                    Pick::Default,
                ],
            },
            ..plan
        };
        check_built("standard disrupter", standard, Stack::Standard, || {
            fuzz_marshal_standard_disrupter::<Mock>(input(Vec::new(), 0));
        });
        check_built("coding disrupter", plan, Stack::Coding, || {
            fuzz_marshal_coding_disrupter::<Mock>(input(Vec::new(), 0));
        });
        check_built("standard multi-epoch", standard, Stack::Standard, || {
            let _ = fuzz_marshal_standard_multi_epoch::<Mock>(
                FramedMultiEpoch::decode(&[]).into_inner(),
            );
        });
        check_built("coding multi-epoch", plan, Stack::Coding, || {
            let _ =
                fuzz_marshal_coding_multi_epoch::<Mock>(FramedMultiEpoch::decode(&[]).into_inner());
        });
    }

    /// Set in a child process's environment, so the child test runs only
    /// there.
    const CHILD_ENV: &str = "MARSHAL_KNOBS_UNIT_TEST_CHILD";

    /// The override of the child: a liveness-safe leader timeout that is not
    /// the default.
    const PIN: &str = "leader_timeout=2000ms";

    /// The entry of the override child, a no-op outside it: a deferred
    /// disrupter run of the empty tape, whose plan is the default, under
    /// [`PIN`]. Every engine it builds holds the pinned leader timeout.
    #[test]
    fn a_child_process_runs_a_disrupter_under_the_override() {
        if std::env::var_os(CHILD_ENV).is_none() {
            return;
        }
        let pinned = KnobOverride::parse(PIN)
            .expect("a valid override")
            .apply(KnobPlan::DEFAULT);
        assert_ne!(pinned, KnobPlan::DEFAULT);
        let built = tap::built(|| {
            crate::marshal::fuzz_marshal_standard_disrupter::<SimplexCertificateMock>(input(
                Vec::new(),
                0,
            ));
        });
        let engines: Vec<_> = built
            .iter()
            .filter(|built| matches!(built, tap::Built::Engine { .. }))
            .collect();
        assert!(!engines.is_empty(), "{built:?}");
        for engine in engines {
            assert_eq!(
                *engine,
                tap::Built::Engine {
                    leader_timeout: pinned.leader_timeout()
                }
            );
        }
    }

    /// A disrupter run pins the override on the plan its tape draws: every
    /// engine of the run in the child process is built with the pinned leader
    /// timeout, and the run passes.
    #[test]
    fn a_disrupter_run_applies_the_override_to_every_engine() {
        let (_, path) = module_path!().split_once("::").expect("a crate path");
        let entry = format!("{path}::a_child_process_runs_a_disrupter_under_the_override");
        let output = Command::new(std::env::current_exe().expect("the test binary"))
            .args(["--exact", &entry, "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .env(KNOB_OVERRIDE_ENV, PIN)
            .output()
            .expect("the child process runs");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(
            stdout.contains(" 1 passed;"),
            "the child ran no test: {stdout}"
        );
    }

    /// A drawn plan depends on the tape alone, through a stream of its own.
    #[test]
    fn the_draw_is_a_function_of_the_tape() {
        let mut changed = 0;
        for seed in 0..64u8 {
            let tape: Vec<u8> = (0..64).map(|at| seed.wrapping_mul(31) ^ at).collect();
            let plan = MarshalKnobPlan::draw(&tape, Stack::Coding);
            assert_eq!(plan, MarshalKnobPlan::draw(&tape, Stack::Coding));
            changed += usize::from(plan != MarshalKnobPlan::DEFAULT);
        }
        assert!(changed > 0);
    }
}
