//! Clogs and slow links on the database-adapter target: an environment fault
//! at the channel layer, with every identity correct (R28).
//!
//! The faults are the consensus fuzzers' own, used as they are rather than
//! copied (R16's one exception): a clog holds what one node sends or receives
//! for a while and then delivers it in arrival order, at the receivers
//! ([`clog`]); a slow plan gives every directed pair a speed class, until GST
//! on a run whose faults heal there and for the whole run otherwise, and, on
//! some pairs, short spells of extra latency ([`slow`]).
//! Neither changes what a message says, and neither touches the twins,
//! rollback, or any other target: every hook here does nothing unless
//! [`NetFaults::run`] armed a plan on this thread.
//!
//! Both plans come from one 16-byte plan slot right after the inner input's
//! config extensions ([`NetFaultsExt`]): the clog plan from its first 8 bytes,
//! the slow plan from its last 8, so a mutation of one never moves the other,
//! the inner input's extensions or its tape. The empty input has neither plan.
//! The clogs and the spells are drawn for the consensus fuzzers' 30 s fault
//! phase, and a restart run here ends within about 10 s, so both fit into
//! [`FAULT_WINDOW`]: every clog's start and length are divided by
//! [`CLOG_SCALE`], and the spells are fitted with [`SlowPlan::fit_spells`]. No
//! clog holds anything before the cluster's first applied height, or before
//! [`clog::ONSET_FALLBACK`] when it comes later ([`clog::gated`]); each clog
//! keeps its drawn end.
//!
//! The same slot decides whether the faults are temporary or persistent
//! ([`NetFaults::heal_at_gst`]): seven slots in eight heal at GST, one in
//! eight keeps the links degraded past it, and the empty input heals. A temporary
//! run heals at GST to the full loss-free mesh ([`heal_at_gst`]); unpruned, it
//! is then held to post-GST liveness (I16) like an undegraded run. A pruned
//! run with any clog or slow link armed, and every persistent run, stay
//! safety-only under R8 ([`liveness::classify_prune_mode`]).

use super::{
    PublicKey,
    db_restarts::run_stateful_db_restarts,
    framing::{FramedInner, FramedInput, PLAN_SLOT_BYTES, PlanExtension, SlottedFramedInput},
    input::StatefulDbRestartsFuzzInput,
    invariants::EngineObservations,
    liveness::{self, HealMode},
    reach,
    runner::{self, LINK, Reportable, RunReport},
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus_fuzz_core::{
    clog::{self, Clog, ClogPlan, Clogged},
    ingress::{self, Sample},
    slow::{self, Delta, SlowPlan, Slowed},
};
use commonware_p2p::simulated::{Link, Oracle, Receiver};
use commonware_runtime::{Clock as _, Supervisor as _, deterministic};
use std::{cell::Cell, fmt, ops::Range, time::Duration};

/// Every drawn clog starts and lasts this many times sooner and shorter, so
/// that it lands within [`FAULT_WINDOW`].
pub const CLOG_SCALE: u32 = 3;

/// Every drawn clog and slow spell ends within this window from the network's
/// start: the clogs' window divided by [`CLOG_SCALE`], 10 s, about the length
/// of a restart run.
pub const FAULT_WINDOW: Duration = clog::CLOG_WINDOW.checked_div(CLOG_SCALE).unwrap();

/// How long a heal at GST waits for every node held to I16 to read what the
/// network delivered to it before the heal ([`clog::drain`]) before it fails
/// with [`BLIND_AFTER_GST`].
pub(super) const CLOG_DRAIN_BOUND: Duration = Duration::from_secs(10);

/// The start of the failure message of a run whose heal at GST cannot read
/// fresh baselines: a node has not read every message the network delivered
/// to it before the heal.
pub(super) const BLIND_AFTER_GST: &str = "I16 violated: glue: blind after GST";

/// The input of the clogged database-adapter target.
pub type StatefulDbRestartsClogFuzzInput = NetFaults<StatefulDbRestartsFuzzInput>;

/// A target's input `inner` with the clogs and slow links of its run.
#[derive(Clone, Debug)]
pub struct NetFaults<I> {
    /// The target's own input.
    pub inner: I,
    /// The clogs of the run.
    pub clogs: ClogPlan,
    /// The slow links of the run.
    pub slow: SlowPlan,
    /// Whether the clogs and slow links heal at GST (temporary) or keep the
    /// links degraded past it (persistent).
    pub heal_at_gst: bool,
}

/// The bytes of the plan slot the clog plan is drawn from.
const CLOG_SUBSLOT: Range<usize> = 0..8;

/// The bytes of the plan slot the slow plan is drawn from.
const SLOW_SUBSLOT: Range<usize> = 8..PLAN_SLOT_BYTES;

/// The bits of the first byte of each sub-slot, XORed together, that choose
/// the heal at GST: any of them set heals, so seven slots in eight do.
const HEAL_SELECTOR: u8 = 0x07;

/// The plan slot of a clogged target: the clog plan from its first 8 bytes,
/// scaled by [`CLOG_SCALE`], the slow plan from its last 8, fitted into
/// [`FAULT_WINDOW`], and the heal at GST from the first byte of each
/// ([`HEAL_SELECTOR`]). The empty input has neither plan and heals at GST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NetFaultsExt {
    /// The slot the plans were drawn from.
    pub(crate) slot: [u8; PLAN_SLOT_BYTES],
    /// The clogs of the run.
    pub(crate) clogs: ClogPlan,
    /// The slow links of the run.
    pub(crate) slow: SlowPlan,
    /// Whether the clogs and slow links heal at GST.
    pub(crate) heal_at_gst: bool,
}

impl PlanExtension for NetFaultsExt {
    const FALLBACK_TAG: u8 = 0x39;

    fn empty_baseline() -> Self {
        Self {
            slot: [0; PLAN_SLOT_BYTES],
            clogs: ClogPlan::default(),
            slow: SlowPlan::default(),
            heal_at_gst: true,
        }
    }

    fn decode_slot(slot: &[u8; PLAN_SLOT_BYTES]) -> Self {
        let mut slow = SlowPlan::draw(&slot[SLOW_SUBSLOT]);
        slow.fit_spells(FAULT_WINDOW);
        Self {
            slot: *slot,
            clogs: scaled(&ClogPlan::draw(&slot[CLOG_SUBSLOT])),
            slow,
            heal_at_gst: (slot[CLOG_SUBSLOT.start] ^ slot[SLOW_SUBSLOT.start]) & HEAL_SELECTOR != 0,
        }
    }

    fn encode_slot(&self, out: &mut [u8; PLAN_SLOT_BYTES]) {
        *out = self.slot;
    }
}

#[expect(
    private_bounds,
    reason = "the framing traits stay inside the crate, which instantiates NetFaults with its own framed inputs only"
)]
impl<I: FramedInner> NetFaults<I> {
    /// The length of the inner input's config extensions and the plan slot;
    /// the tape starts here.
    pub(crate) const PREFIX_LEN: usize = SlottedFramedInput::<I::Config, NetFaultsExt>::PREFIX_LEN;

    /// The bytes of an encoded input that hold the plan slot.
    pub(crate) const SLOT: Range<usize> = FramedInput::<I::Config>::PREFIX_LEN..Self::PREFIX_LEN;

    /// Decodes the fuzzer's input `raw` in one pass: the inner input's config
    /// extensions, the 16-byte plan slot and the tape.
    pub fn decode(raw: &[u8]) -> Self {
        let SlottedFramedInput {
            extensions,
            plan,
            tape,
        } = SlottedFramedInput::<I::Config, NetFaultsExt>::decode(raw);
        Self {
            inner: I::from_framed(FramedInput { extensions, tape }),
            clogs: plan.clogs,
            slow: plan.slow,
            heal_at_gst: plan.heal_at_gst,
        }
    }

    /// The bytes of the inner input's extensions, `slot` and the inner tape:
    /// they decode to the inner input with the plans of `slot` when the tape
    /// has `MIN_TAPE_LEN` to `MAX_RAW_BYTES` bytes.
    pub fn encode_with_slot(&self, slot: [u8; PLAN_SLOT_BYTES]) -> Vec<u8>
    where
        I: Clone,
    {
        let FramedInput { extensions, tape } = self.inner.clone().into_framed();
        SlottedFramedInput {
            extensions,
            plan: NetFaultsExt {
                slot,
                ..NetFaultsExt::empty_baseline()
            },
            tape,
        }
        .encode()
    }
}

/// `plan` with every clog's start and length divided by [`CLOG_SCALE`], each
/// length at least 1 ms. The clogs keep their strict order of start and of
/// end; two that end at the same instant may end up to 1 ns apart, as the start
/// and the length are rounded down apart.
fn scaled(plan: &ClogPlan) -> ClogPlan {
    ClogPlan::new(
        plan.clogs()
            .iter()
            .map(|clog| Clog {
                start: clog.start / CLOG_SCALE,
                length: (clog.length / CLOG_SCALE).max(Duration::from_millis(1)),
                ..*clog
            })
            .collect(),
    )
}

impl<'a, I: FramedInner> Arbitrary<'a> for NetFaults<I> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::decode(u.bytes(u.len())?))
    }

    fn arbitrary_take_rest(u: Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self::decode(u.take_rest()))
    }
}

/// The GST heal of the run in flight on this thread ([`NetFaults::run`]).
#[derive(Clone, Copy, Debug)]
struct GstHeal {
    /// Whether the clogs and slow links heal at GST.
    heal_at_gst: bool,
    /// The most the slow plan adds to a link's latency and jitter before GST
    /// ([`slowest_delta`]).
    slowest: Delta,
}

thread_local! {
    /// The GST heal of the run [`NetFaults::run`] runs on this thread.
    static HEAL_AT_GST: Cell<Option<GstHeal>> = const { Cell::new(None) };
}

/// Restores the GST heal it replaced when dropped, also on unwind.
struct ScopedHeal(Option<GstHeal>);

impl ScopedHeal {
    fn arm(heal: GstHeal) -> Self {
        Self(HEAL_AT_GST.replace(Some(heal)))
    }
}

impl Drop for ScopedHeal {
    fn drop(&mut self) {
        HEAL_AT_GST.set(self.0);
    }
}

/// The most `plan` adds to a link before GST once attached with
/// [`slow::MARSHAL_CLASSES`], as [`slow::slowest`] computes it: the largest
/// latency and the largest jitter any pair's class adds, the latency with the
/// largest extra latency of any spell on top.
fn slowest_delta(plan: &SlowPlan) -> Delta {
    let nodes = plan.nodes();
    let (latency, jitter) = (0..nodes)
        .flat_map(|sender| (0..nodes).map(move |receiver| (sender, receiver)))
        .map(|(sender, receiver)| slow::MARSHAL_CLASSES[usize::from(plan.class(sender, receiver))])
        .fold(
            (Duration::ZERO, Duration::ZERO),
            |(latency, jitter), delta| (latency.max(delta.latency), jitter.max(delta.jitter)),
        );
    let extra = plan
        .spells()
        .iter()
        .map(|spell| spell.extra)
        .max()
        .unwrap_or_default();
    Delta {
        latency: latency + extra,
        jitter,
    }
}

impl<I> NetFaults<I> {
    /// Runs `f` on the inner input with both plans and the heal at GST armed
    /// on this thread, and reports what they did. Everything is disarmed when
    /// `f` returns or unwinds.
    ///
    /// The run checks I15 (`check_ingress`). Its precondition holds here:
    /// the only ingress mailbox that drops is each engine's buffered broadcast
    /// engine's, which handles each block without waiting on the network;
    /// every engine is correct and sends about one block per view through the
    /// simulated network's quota, and under a forwarding policy at most one
    /// forwarded copy per peer per view, far below the mailbox's capacity;
    /// the clogs release what they hold paced, at most four messages at one
    /// instant and at most half the mailbox's capacity; and a
    /// slow link or a spell changes only the simulated network's links, so
    /// what a spell bunches stays far below the mailbox's capacity, and the
    /// receivers pace each origin to a quota burst and then the quota's rate,
    /// or behind a hold queue the rest for the clogs' paced release, in any
    /// case.
    pub fn run(self, f: impl FnOnce(I) -> RunReport) -> NetFaultsReport {
        let (run, held, slowed) = self.armed(f);
        NetFaultsReport { run, held, slowed }
    }

    /// Runs `f` on the inner input with both plans and the heal at GST armed
    /// on this thread, as [`Self::run`] arms them, and records which plans are
    /// armed ([`reach`]). Returns what `f` returns, the messages a clog held
    /// and the links the slow plan changed.
    pub(super) fn armed<R>(self, f: impl FnOnce(I) -> R) -> (R, usize, usize) {
        let Self {
            inner,
            clogs,
            slow,
            heal_at_gst,
        } = self;
        let _heal = ScopedHeal::arm(GstHeal {
            heal_at_gst,
            slowest: slowest_delta(&slow),
        });
        ingress::checked(|| {
            Clogged { inner, plan: clogs }.run(|inner| {
                let (run, slowed) = clog::gated(clog::ONSET_FALLBACK, || {
                    Slowed { inner, plan: slow }.run(|inner| {
                        record_armed();
                        let run = f(inner);
                        (run, slowed())
                    })
                });
                (run, clog::held_this_run(), slowed)
            })
        })
    }
}

/// Records the plans armed on this thread: a clog plan with a clog, and a
/// slow plan that slows a link.
fn record_armed() {
    if clog::armed() {
        reach::record(reach::labels::fault::CLOG_ACTIVE);
    }
    if slow::armed() {
        reach::record(reach::labels::fault::SLOW_ACTIVE);
    }
}

/// I15, when the run checks it ([`ingress::checked`]): no correct engine of
/// `engines` dropped a decoded message at a full ingress mailbox, as the
/// encoded metrics `metrics` returns count it. It encodes them only when the
/// run checks I15. A snapshot before an engine's crash takes
/// [`Sample::Optional`], since its counters go with its tasks; the
/// measurement point takes [`Sample::Required`].
pub(super) fn check_ingress(metrics: impl FnOnce() -> String, engines: &[usize], sample: Sample) {
    if !ingress::armed() {
        return;
    }
    ingress::check_no_dropped(
        "I15",
        &metrics(),
        sample,
        ingress::labelled("index", engines),
    );
}

/// The links of this run that a slow plan changed: the links it gave a pair
/// with a slower class, and every link a spell installed.
fn slowed() -> usize {
    slow::log()
        .iter()
        .filter(|call| {
            call.spell.is_some() || call.latency != LINK.latency || call.jitter != LINK.jitter
        })
        .count()
}

/// What a run of the clogged database-adapter target measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetFaultsReport {
    /// What the restart cluster's checks compared.
    pub run: RunReport,
    /// Messages a clog held at a receiver before it delivered them.
    pub held: usize,
    /// Links the slow plan changed: those it gave a pair with a slower class,
    /// and every link a spell installed.
    pub slowed: usize,
}

impl fmt::Display for NetFaultsReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} held={} slowed={}", self.run, self.held, self.slowed)
    }
}

impl Reportable for NetFaultsReport {
    fn measured(&self) -> bool {
        self.run.measured()
    }
}

/// libFuzzer entry point.
pub fn fuzz_stateful_cert_mock_restarts_db_clog(input: StatefulDbRestartsClogFuzzInput) {
    let raw_bytes = input.inner.raw_bytes.clone();
    let controls = format!(
        "{:?} {} {} clogs={:?} slow={:?} heal_at_gst={}",
        input.inner,
        input.inner.pipeline(),
        super::knobs::ClusterSettings::draw(&raw_bytes),
        input.clogs,
        input.slow,
        input.heal_at_gst,
    );
    runner::report_input(&controls, &raw_bytes, || {
        run_stateful_db_restarts_clog(input)
    });
}

/// Run one restart schedule over the selected database backend with the
/// input's clogs and slow links, and return what it measured.
///
/// A run is fully determined by its input.
pub fn run_stateful_db_restarts_clog(input: StatefulDbRestartsClogFuzzInput) -> NetFaultsReport {
    input.run(run_stateful_db_restarts)
}

/// Records what [`run_stateful_db_restarts_clog`] decides for `input` before
/// its runtime starts, under its plans ([`super::db_restarts::record_planned`]).
/// Nothing starts.
pub(super) fn record_planned(input: StatefulDbRestartsClogFuzzInput) {
    let _ = input.armed(super::db_restarts::record_planned);
}

/// Whether a non-empty clog or slow plan is armed on this thread.
pub(super) fn any_armed() -> bool {
    clog::armed() || slow::armed()
}

/// Whether the run in flight on this thread heals its plans at GST: as the
/// empty input does outside [`NetFaults::run`].
fn heals_at_gst() -> bool {
    HEAL_AT_GST.get().is_none_or(|heal| heal.heal_at_gst)
}

/// Whether a plan is armed and keeps the links slowed or clogged past GST:
/// the run stays safety-only under R8.
pub(super) fn persistent_degraded() -> bool {
    any_armed() && !heals_at_gst()
}

/// Whether a plan is armed and heals at GST ([`heal_at_gst`]).
pub(super) fn temporary_degraded() -> bool {
    any_armed() && heals_at_gst()
}

/// The longest a run whose restart schedule has `restarts` events keeps its
/// clogs and slow links after its engines start before it reaches GST, when
/// it restarts no node and a plan is armed and heals at GST
/// ([`temporary_degraded`]): [`FAULT_WINDOW`], within which of the network's
/// start, which comes before the engines', every drawn clog and spell ends.
/// Zero otherwise: a run that restarts a node reaches GST when its paced
/// restarts end, and a persistent run keeps its faults past GST.
pub(super) fn fault_window_without_restarts(restarts: usize) -> Duration {
    if restarts == 0 && temporary_degraded() {
        FAULT_WINDOW
    } else {
        Duration::ZERO
    }
}

/// Keeps the clogs and slow links of a run that restarts no node for its
/// fault window ([`fault_window_without_restarts`]), so its heal at GST
/// comes after they acted. Without a window it returns at once, with no
/// await point.
pub(super) async fn hold_without_restarts(context: &deterministic::Context, window: Duration) {
    if !window.is_zero() {
        context.sleep(window).await;
    }
}

/// The longest a heal at GST of a run whose links are `link` without slow
/// links can wait before its baselines are read, for the runtime's deadline:
/// the longest latency of the slowest link the armed slow plan makes of
/// `link`, [`CLOG_DRAIN_BOUND`] and [`liveness::PROCESSING_ALLOWANCE`], when
/// the run heals at GST ([`temporary_degraded`]); zero otherwise. It reads
/// the plan [`NetFaults::run`] armed, so it holds before the network
/// attaches the plan.
pub(super) fn drain_bound(link: &Link) -> Duration {
    if !temporary_degraded() {
        return Duration::ZERO;
    }
    let slowest = HEAL_AT_GST
        .get()
        .map_or(link.clone(), |heal| heal.slowest.apply(link));
    liveness::longest_latency(&slowest) + CLOG_DRAIN_BOUND + liveness::PROCESSING_ALLOWANCE
}

/// Heals the clogs and slow links of a run whose plans heal at GST
/// ([`temporary_degraded`]), over the network of `oracle` between
/// `participants`, whose links are `link` without slow links, and waits for
/// the nodes of `drained`, those held to I16:
/// 1. ends the slow links so that every pair gets `link` ([`slow::gst_to_heal`]);
/// 2. installs `link` on every ordered pair in place, which keeps the
///    messages in flight ([`slow::install`]);
/// 3. releases every clog, paced ([`clog::release_all`]).
///
/// Under [`HealMode::Progress`] it then waits until every message sent
/// before GST has crossed its link (the longest latency of
/// [`slow::slowest`]) and every node of `drained` has read what the network
/// delivered to it ([`clog::drain`]); [`liveness::end_fault_phase`] then adds
/// its processing allowance and reads the baselines. When one has not read it
/// within [`CLOG_DRAIN_BOUND`], no fresh baseline can be read, and it returns
/// the I16 failure message, starting with [`BLIND_AFTER_GST`], for the caller
/// to raise after its end-of-run safety checks ([`liveness::WaitResult::Stalled`]).
/// Under [`HealMode::SafetyOnly`] it does not wait.
#[must_use]
pub(super) async fn heal_at_gst(
    context: &deterministic::Context,
    oracle: &Oracle<PublicKey, deterministic::Context>,
    participants: &[PublicKey],
    drained: &[PublicKey],
    link: &Link,
    mode: HealMode,
) -> Option<String> {
    slow::gst_to_heal().await;
    for sender in 0..participants.len() {
        for receiver in (0..participants.len()).filter(|receiver| *receiver != sender) {
            slow::install(oracle, participants, sender, receiver, link)
                .await
                .expect("link must be installed");
        }
    }
    clog::release_all().await;
    if mode != HealMode::Progress {
        return None;
    }
    context
        .sleep(liveness::longest_latency(&slow::slowest(link)))
        .await;
    let drained = clog::drain(context, drained, CLOG_DRAIN_BOUND).await;
    (!drained).then(|| {
        format!(
            "{BLIND_AFTER_GST}: a node left messages delivered before the heal unread for \
             {CLOG_DRAIN_BOUND:?}"
        )
    })
}

/// The context of the clogs a network about to start will carry, when this
/// run armed a clog plan; no context is created otherwise.
pub(super) fn clog_context(context: &deterministic::Context) -> Option<deterministic::Context> {
    clog::armed().then(|| context.child("clogs"))
}

/// Start the armed plans on a network whose links are not installed yet.
pub(super) fn attach(clogs: Option<&deterministic::Context>, participants: &[PublicKey]) {
    if let Some(clogs) = clogs {
        clog::attach(clogs, participants);
    }
    slow::attach(&slow::MARSHAL_CLASSES);
}

/// Start this run's clogs at the first height any of `observations` applies,
/// when its clog plan waits on its first progress ([`clog::gated`]).
pub(super) fn open_on_progress(
    context: &deterministic::Context,
    observations: &[EngineObservations],
) {
    clog::open_when(context, || {
        let (clock, observations) = (context.child("clog_progress"), observations.to_vec());
        async move {
            // The gate's own fallback ends the watch; a wait that gives up
            // first must not open the gate.
            if !runner::wait_for_progress(&clock, clog::CLOG_WINDOW, || {
                observations.iter().any(|node| node.max_applied() > 0)
            })
            .await
            {
                std::future::pending::<()>().await;
            }
        }
    });
}

/// The link to install from participant `sender` to participant `receiver`
/// in place of `base`: `base` slowed by the pair's class, or `base` itself
/// outside a slowed run.
pub(super) fn link(sender: usize, receiver: usize, base: &Link) -> Link {
    slow::link(sender, receiver, base)
}

/// Start the slow plan's spells on a network whose links are installed.
pub(super) fn spells(
    context: &deterministic::Context,
    oracle: &Oracle<PublicKey, deterministic::Context>,
    participants: &[PublicKey],
) {
    slow::spells(context, oracle, participants);
}

/// A receiver of `identity` behind the clogs of this run; a plain forwarder
/// outside a clogged run.
pub(super) fn wrap(
    context: &deterministic::Context,
    identity: &PublicKey,
    receiver: Receiver<PublicKey>,
) -> clog::Receiver<PublicKey> {
    clog::wrap(context, identity, receiver)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::stateful::{
        framing::{
            ConfigTuple, MIN_TAPE_LEN,
            tests::{
                Framed, boundary_reach_and_locality, defined_region, framed_contract, random_bytes,
            },
        },
        input::{DatabaseKind, DbRestartsLayout, PruneControls},
        knobs::{self, ClusterSettings},
        liveness::{LivenessOutcome, LivenessSkip, shares},
        restarts,
        runner::Outcome,
    };
    use commonware_consensus::types::TermLength;
    use commonware_consensus_fuzz_core::{
        clog::{CLOG_WINDOW, Dir},
        slow::{NODES, Spell},
    };
    use commonware_macros::test_group;
    use commonware_utils::{NZU32, NZUsize, TestRng};
    use rand::RngExt as _;
    use std::collections::BTreeSet;

    /// A run that does not check I15 encodes no metrics for it.
    #[test]
    fn an_unchecked_run_encodes_no_metrics() {
        check_ingress(|| panic!("metrics encoded"), &[0], Sample::Required);
    }

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn inner(
        database: DatabaseKind,
        required_heights: u8,
        restarts: u8,
        seed: u8,
    ) -> StatefulDbRestartsFuzzInput {
        StatefulDbRestartsFuzzInput {
            database,
            required_heights,
            term_length: TermLength::new(NZU32!(1)),
            restarts,
            prune: Some(PruneControls {
                maintenance_interval: 1,
                retained_marshal_blocks: 1,
                retained_qmdb_blocks: 0,
            }),
            raw_bytes: tape(seed),
        }
    }

    /// A clog of `node` holding `dir` from `start` for `length`, in
    /// milliseconds.
    const fn clog(node: u8, dir: Dir, start: u64, length: u64) -> Clog {
        Clog {
            node,
            dir,
            start: Duration::from_millis(start),
            length: Duration::from_millis(length),
        }
    }

    /// Every pair on `class`, with `spells` on top.
    fn slow(class: u8, spells: Vec<Spell>) -> SlowPlan {
        let mut classes = [[class; NODES]; NODES];
        for (node, row) in classes.iter_mut().enumerate() {
            row[node] = 0;
        }
        SlowPlan::new(classes).with_spells(spells)
    }

    /// Every class, on the pairs of `sender + receiver` modulo the classes,
    /// with `spells` on top.
    fn mixed(spells: Vec<Spell>) -> SlowPlan {
        let mut classes = [[0; NODES]; NODES];
        for (sender, row) in classes.iter_mut().enumerate() {
            for (receiver, class) in row.iter_mut().enumerate() {
                if sender != receiver {
                    *class = ((sender + receiver) % slow::CLASSES) as u8;
                }
            }
        }
        SlowPlan::new(classes).with_spells(spells)
    }

    /// A spell on `sender -> receiver` from `start` for `length`, adding
    /// `extra`, in milliseconds.
    const fn spell(sender: usize, receiver: usize, start: u64, length: u64, extra: u64) -> Spell {
        Spell {
            sender,
            receiver,
            start: Duration::from_millis(start),
            length: Duration::from_millis(length),
            extra: Duration::from_millis(extra),
        }
    }

    /// A run, with the spells the slow plan installed.
    fn run(input: StatefulDbRestartsClogFuzzInput) -> (NetFaultsReport, usize) {
        let mut spells = 0;
        let report = input.run(|inner| {
            let report = run_stateful_db_restarts(inner);
            spells = slow::log()
                .iter()
                .filter(|call| call.spell.is_some())
                .count();
            report
        });
        (report, spells)
    }

    /// The bytes of a decoded fixed input: a spread of every byte value,
    /// different for each seed.
    fn bytes(seed: u32, len: u32) -> Vec<u8> {
        (0..len)
            .map(|index| {
                (index.wrapping_mul(2_654_435_761u32.wrapping_add(seed * 977)) >> 13) as u8
                    ^ (seed as u8).wrapping_mul(37)
            })
            .collect()
    }

    fn decode(bytes: &[u8]) -> StatefulDbRestartsClogFuzzInput {
        StatefulDbRestartsClogFuzzInput::decode(bytes)
    }

    /// No clog holds anything before the cluster's first applied height: a
    /// clog drawn from the run's start is applied only then, within the
    /// gate's fallback, and still ends as drawn when it persists past GST.
    #[test]
    fn a_clog_starts_at_the_first_applied_height() {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let report = NetFaults {
            inner: inner(DatabaseKind::Any, 4, 1, 3),
            clogs: ClogPlan::new(vec![clog(1, Dir::Both, 0, 2_000)]),
            slow: SlowPlan::default(),
            heal_at_gst: false,
        }
        .run(run_stateful_db_restarts);
        assert!(report.measured(), "{report}");
        let log = clog::log();
        assert_eq!(log.len(), 2, "{log:?}");
        assert!(
            log[0].0 > Duration::ZERO && log[0].0 < clog::ONSET_FALLBACK,
            "{log:?}"
        );
        assert_eq!((log[0].2, log[0].3), (true, true), "{log:?}");
        assert!(
            log[1].0 >= Duration::from_millis(2_000) && log[1].0 < Duration::from_millis(2_100),
            "{log:?}"
        );
    }

    /// The explicit plans, one per adapter: clogs of each direction, every
    /// slow class, and spells, all early in the run, healing at GST and
    /// persisting past it in turn.
    fn planned() -> Vec<StatefulDbRestartsClogFuzzInput> {
        vec![
            NetFaults {
                inner: inner(DatabaseKind::Any, 6, 2, 3),
                clogs: ClogPlan::new(vec![clog(1, Dir::Both, 300, 2_000)]),
                slow: slow(2, vec![spell(0, 2, 200, 100, 800)]),
                heal_at_gst: true,
            },
            NetFaults {
                inner: inner(DatabaseKind::ImmutableStandard, 4, 2, 3),
                clogs: ClogPlan::new(vec![
                    clog(2, Dir::Receive, 100, 1_500),
                    clog(3, Dir::Send, 800, 1_000),
                ]),
                slow: slow(
                    1,
                    vec![spell(1, 0, 400, 50, 2_000), spell(3, 2, 100, 20, 300)],
                ),
                heal_at_gst: false,
            },
            NetFaults {
                inner: inner(DatabaseKind::KeylessStandard, 5, 3, 7),
                clogs: ClogPlan::new(vec![clog(0, Dir::Send, 500, 3_000)]),
                slow: mixed(vec![spell(2, 1, 900, 100, 250)]),
                heal_at_gst: true,
            },
            NetFaults {
                inner: inner(DatabaseKind::Current, 4, 2, 11),
                clogs: ClogPlan::new(vec![clog(3, Dir::Receive, 200, 1_200)]),
                slow: slow(1, vec![spell(0, 1, 300, 50, 600)]),
                heal_at_gst: false,
            },
            NetFaults {
                inner: inner(DatabaseKind::ImmutableCompact, 4, 2, 13),
                clogs: ClogPlan::new(vec![
                    clog(1, Dir::Send, 100, 800),
                    clog(2, Dir::Both, 600, 900),
                ]),
                slow: mixed(vec![spell(3, 0, 250, 20, 1_000)]),
                heal_at_gst: true,
            },
            NetFaults {
                inner: inner(DatabaseKind::KeylessCompact, 4, 2, 17),
                clogs: ClogPlan::new(vec![clog(0, Dir::Both, 400, 1_500)]),
                slow: slow(2, vec![spell(1, 3, 150, 100, 400)]),
                heal_at_gst: false,
            },
        ]
    }

    /// Checks that `slow`, the slow plan of `data`, is the drawn plan with its
    /// spells fitted into [`FAULT_WINDOW`]: the drawn classes, and each spell
    /// a drawn spell of its pair with its extra latency, starting no later
    /// than the drawn start divided by [`CLOG_SCALE`], with a length, ending
    /// within the window and overlapping no other spell of its pair. Returns
    /// the number of spells.
    fn assert_fitted(slow: &SlowPlan, data: &[u8]) -> usize {
        let drawn = SlowPlan::draw(data);
        for sender in 0..NODES {
            for receiver in 0..NODES {
                assert_eq!(
                    slow.class(sender, receiver),
                    drawn.class(sender, receiver),
                    "{sender}->{receiver}"
                );
            }
        }
        for spell in slow.spells() {
            assert!(
                !spell.length.is_zero() && spell.end() <= FAULT_WINDOW,
                "{spell:?}"
            );
            assert!(
                drawn.spells().iter().any(|from| {
                    (from.sender, from.receiver, from.extra)
                        == (spell.sender, spell.receiver, spell.extra)
                        && spell.start <= from.start / CLOG_SCALE
                }),
                "{spell:?}"
            );
        }
        // A valid plan: sorted, with no overlap on a pair.
        let _ = SlowPlan::default().with_spells(slow.spells().to_vec());
        slow.spells().len()
    }

    impl<I: FramedInner + Clone + for<'a> Arbitrary<'a>> Framed for NetFaults<I> {
        const PREFIX: usize = <I::Config as ConfigTuple>::LEN + PLAN_SLOT_BYTES;

        fn decode(raw: &[u8]) -> Self {
            Self::decode(raw)
        }

        /// Encodes with the slot `raw` decodes its plans from; the empty
        /// input, which has no slot, with the all-zero one.
        fn encode_from(&self, raw: &[u8]) -> Vec<u8> {
            let config = <I::Config as ConfigTuple>::LEN;
            let slot = if raw.is_empty() {
                vec![0; PLAN_SLOT_BYTES]
            } else {
                defined_region(raw, config, PLAN_SLOT_BYTES, 0x39)
            };
            self.encode_with_slot(slot.try_into().unwrap())
        }

        fn tape(&self) -> Vec<u8> {
            self.inner.clone().into_framed().tape
        }

        fn same_plans(&self, other: &Self) -> bool {
            self.clogs == other.clogs
                && self.slow == other.slow
                && self.heal_at_gst == other.heal_at_gst
        }
    }

    /// The canonical bytes of the inner input of `input`.
    fn inner_bytes<I: FramedInner + Clone>(input: &NetFaults<I>) -> Vec<u8> {
        input.inner.clone().into_framed().encode()
    }

    /// The plans and the heal at GST of `slot`.
    fn slot_plans(slot: &[u8]) -> (ClogPlan, SlowPlan, bool) {
        let plan = NetFaultsExt::decode_slot(&slot.try_into().unwrap());
        (plan.clogs, plan.slow, plan.heal_at_gst)
    }

    /// The plans and the heal at GST of `input`.
    fn plans<I>(input: &NetFaults<I>) -> (ClogPlan, SlowPlan, bool) {
        (input.clogs.clone(), input.slow.clone(), input.heal_at_gst)
    }

    /// Checks the plan slot of `NetFaults<I>` on decoded plans:
    /// - the empty input has neither plan and heals at GST;
    /// - a short input draws both plans and the heal from the slot it
    ///   completes under the slot's tag, and its config is the inner input's
    ///   own; inputs of 1 to 16 bytes already reach clogs, slow links, and
    ///   both a heal at GST and a persistent run;
    /// - a normal input draws both plans and the heal from its literal slot;
    ///   a mutation of one half of the slot moves neither the other plan nor
    ///   the inner input, and a mutation of a config or tape byte moves no
    ///   plan and no heal;
    /// - an input encoded with a slot decodes to its inner input and that
    ///   slot's plans and heal.
    pub(crate) fn plan_slot_contract<I: FramedInner + Clone>() {
        let config = <I::Config as ConfigTuple>::LEN;
        let prefix = config + PLAN_SLOT_BYTES;
        let empty = NetFaults::<I>::decode(&[]);
        assert!(empty.clogs.is_empty() && empty.slow.is_empty() && empty.heal_at_gst);

        let mut rng = commonware_utils::test_rng();
        for len in 1..prefix + MIN_TAPE_LEN {
            let (mut clogged, mut slowed) = (false, false);
            let mut heals = BTreeSet::new();
            let mut drawn = BTreeSet::new();
            for _ in 0..256 {
                let data = random_bytes(&mut rng, len);
                let input = NetFaults::<I>::decode(&data);
                let slot = defined_region(&data, config, PLAN_SLOT_BYTES, 0x39);
                assert_eq!(plans(&input), slot_plans(&slot), "{data:?}");
                let inner = FramedInput::<I::Config>::decode(&data).encode();
                assert_eq!(inner_bytes(&input)[..config], inner[..config]);
                clogged |= !input.clogs.is_empty();
                slowed |= !input.slow.is_empty();
                heals.insert(input.heal_at_gst);
                drawn.insert(format!("{:?}", (&input.clogs, &input.slow)));
            }
            assert!(drawn.len() > 1, "{len} bytes draw one plan pair");
            if len <= PLAN_SLOT_BYTES {
                assert!(
                    clogged && slowed,
                    "{len} bytes reach no clog or no slow link"
                );
                assert_eq!(heals.len(), 2, "{len} bytes reach one heal mode");
            }
        }

        for _ in 0..512 {
            let len = rng.random_range(prefix + MIN_TAPE_LEN..prefix + 96);
            let data = random_bytes(&mut rng, len);
            let input = NetFaults::<I>::decode(&data);
            assert_eq!(plans(&input), slot_plans(&data[config..prefix]));

            let flip = |range: Range<usize>, rng: &mut TestRng| {
                let mut other = data.clone();
                other[rng.random_range(range)] ^= rng.random_range(1..=u8::MAX);
                NetFaults::<I>::decode(&other)
            };
            let moved = flip(config..config + 8, &mut rng);
            assert_eq!(moved.slow, input.slow);
            assert_eq!(inner_bytes(&moved), inner_bytes(&input));
            let moved = flip(config + 8..prefix, &mut rng);
            assert_eq!(moved.clogs, input.clogs);
            assert_eq!(inner_bytes(&moved), inner_bytes(&input));
            for range in [0..config, prefix..len] {
                let moved = flip(range, &mut rng);
                assert_eq!(plans(&moved), plans(&input));
            }

            let slot: [u8; PLAN_SLOT_BYTES] =
                random_bytes(&mut rng, PLAN_SLOT_BYTES).try_into().unwrap();
            let decoded = NetFaults::<I>::decode(&input.encode_with_slot(slot));
            assert_eq!(inner_bytes(&decoded), inner_bytes(&input));
            assert_eq!(plans(&decoded), slot_plans(&slot));
        }
    }

    /// The bytes of the inner input's extensions.
    const CONFIG: usize = 5;

    #[test]
    fn the_clogged_input_keeps_the_format_contract() {
        assert_eq!(
            SlottedFramedInput::<DbRestartsLayout, NetFaultsExt>::PREFIX_LEN,
            21
        );
        assert_eq!(CONFIG, <DbRestartsLayout as ConfigTuple>::LEN);
        framed_contract::<StatefulDbRestartsClogFuzzInput>();
        boundary_reach_and_locality::<StatefulDbRestartsClogFuzzInput>(&[0..1, 1..2, 2..3, 3..5]);
        plan_slot_contract::<StatefulDbRestartsFuzzInput>();
    }

    /// The scaled clogs and the fitted spells stay inside [`FAULT_WINDOW`],
    /// which is the consensus fault phase divided by [`CLOG_SCALE`].
    #[test]
    fn the_plans_fit_the_fault_window() {
        assert_eq!(CLOG_SCALE, 3);
        assert_eq!(FAULT_WINDOW, CLOG_WINDOW / CLOG_SCALE);
    }

    /// A normal input draws the clog plan from the first 8 bytes of its slot,
    /// scaled by [`CLOG_SCALE`], and the slow plan from the last 8, fitted
    /// into [`FAULT_WINDOW`].
    #[test]
    fn the_plans_read_disjoint_sub_slots() {
        let mut rng = commonware_utils::test_rng();
        let (mut clogged, mut spells) = (0, 0);
        for _ in 0..512 {
            let len = rng.random_range(CONFIG + PLAN_SLOT_BYTES + MIN_TAPE_LEN..96);
            let data = random_bytes(&mut rng, len);
            let input = decode(&data);
            let clogs_slot = &data[CONFIG..CONFIG + 8];
            let slow_slot = &data[CONFIG + 8..CONFIG + PLAN_SLOT_BYTES];
            let drawn = ClogPlan::draw(clogs_slot);
            assert_eq!(input.clogs.clogs().len(), drawn.clogs().len());
            for (clog, drawn) in input.clogs.clogs().iter().zip(drawn.clogs()) {
                assert_eq!((clog.node, clog.dir), (drawn.node, drawn.dir));
                assert_eq!(clog.start, drawn.start / CLOG_SCALE);
                assert_eq!(
                    clog.length,
                    (drawn.length / CLOG_SCALE).max(Duration::from_millis(1))
                );
                assert!(
                    clog.start + clog.length <= CLOG_WINDOW / CLOG_SCALE,
                    "{clog:?}"
                );
            }
            spells += assert_fitted(&input.slow, slow_slot);
            clogged += usize::from(!input.clogs.is_empty());
        }
        assert!(clogged > 0, "no input drew a clog plan");
        assert!(spells > 0, "no input drew a spell");
    }

    /// The heal at GST reads the first byte of each sub-slot and nothing
    /// else: of every pair of those bytes, exactly seven in eight heal, and
    /// every other byte of the slot leaves the heal as it is. The empty
    /// baseline heals.
    #[test_group("slow")]
    #[test]
    fn seven_slots_in_eight_heal_at_gst() {
        assert!(NetFaultsExt::empty_baseline().heal_at_gst);
        let (clog_byte, slow_byte) = (CLOG_SUBSLOT.start, SLOW_SUBSLOT.start);
        let mut rng = commonware_utils::test_rng();
        let mut healing = 0usize;
        for first in 0..=u8::MAX {
            for second in 0..=u8::MAX {
                let mut slot: [u8; PLAN_SLOT_BYTES] =
                    random_bytes(&mut rng, PLAN_SLOT_BYTES).try_into().unwrap();
                slot[clog_byte] = first;
                slot[slow_byte] = second;
                let heal = NetFaultsExt::decode_slot(&slot).heal_at_gst;
                healing += usize::from(heal);
                let other = (0..PLAN_SLOT_BYTES)
                    .filter(|index| ![clog_byte, slow_byte].contains(index))
                    .nth(rng.random_range(0..PLAN_SLOT_BYTES - 2))
                    .unwrap();
                slot[other] ^= rng.random_range(1..=u8::MAX);
                assert_eq!(NetFaultsExt::decode_slot(&slot).heal_at_gst, heal);
            }
        }
        assert_eq!(healing * 8, 7 * 256 * 256);
    }

    /// The slowest link the heal's deadline assumes for a plan is the one
    /// the core computes for that plan once attached with the marshal
    /// classes, for every class and spell the slot draws.
    #[test]
    fn the_drain_bound_reads_the_slowest_link_of_the_plan() {
        let mut rng = commonware_utils::test_rng();
        let mut spells = 0;
        for _ in 0..256 {
            let slot: [u8; PLAN_SLOT_BYTES] =
                random_bytes(&mut rng, PLAN_SLOT_BYTES).try_into().unwrap();
            let plan = NetFaultsExt::decode_slot(&slot).slow;
            spells += plan.spells().len();
            let expected = Slowed::new((), plan.clone()).run(|()| {
                slow::attach(&slow::MARSHAL_CLASSES);
                slow::slowest(&LINK)
            });
            let slowest = slowest_delta(&plan).apply(&LINK);
            assert_eq!(
                (slowest.latency, slowest.jitter),
                (expected.latency, expected.jitter),
                "{plan:?}"
            );
        }
        assert!(spells > 0, "no slot drew a spell");
        let unslowed = slowest_delta(&SlowPlan::default()).apply(&LINK);
        assert_eq!(
            (unslowed.latency, unslowed.jitter),
            (LINK.latency, LINK.jitter)
        );
    }

    /// The deadline of a run makes room for its heal at GST only when its
    /// plans heal there: the in-flight time of its slowest link, the clog
    /// drain bound and the processing allowance, with slow links or with
    /// clogs only. A persistent run, a run without plans and a run outside
    /// [`NetFaults::run`] add nothing.
    #[test]
    fn the_drain_bound_counts_only_a_heal_at_gst() {
        use crate::stateful::liveness::{LivenessOutcome, LivenessSkip};

        let plan = slow(3, vec![spell(0, 1, 100, 50, 2_000)]);
        let clogs = ClogPlan::new(vec![clog(2, Dir::Send, 0, 1_000)]);
        let bound = |clogs: ClogPlan, plan: SlowPlan, heal_at_gst| {
            let mut bound = None;
            NetFaults {
                inner: inner(DatabaseKind::Any, 2, 1, 3),
                clogs,
                slow: plan,
                heal_at_gst,
            }
            .run(|inner| {
                bound = Some(drain_bound(&LINK));
                RunReport::skipped(
                    "drain-bound",
                    "any",
                    "standard",
                    inner.pipeline(),
                    true,
                    runner::Outcome::NoCase,
                    LivenessOutcome::Skipped(LivenessSkip::SkippedRun),
                )
            });
            bound.unwrap()
        };
        let allowance = |link: &Link| {
            liveness::longest_latency(link) + CLOG_DRAIN_BOUND + liveness::PROCESSING_ALLOWANCE
        };
        let slowest = slowest_delta(&plan).apply(&LINK);
        assert_eq!(
            bound(ClogPlan::default(), plan.clone(), true),
            allowance(&slowest)
        );
        assert_eq!(
            bound(clogs.clone(), SlowPlan::default(), true),
            allowance(&LINK)
        );
        assert_eq!(bound(ClogPlan::default(), plan, false), Duration::ZERO);
        assert_eq!(bound(clogs, SlowPlan::default(), false), Duration::ZERO);
        assert_eq!(
            bound(ClogPlan::default(), SlowPlan::default(), true),
            Duration::ZERO
        );
        assert_eq!(drain_bound(&LINK), Duration::ZERO);
    }

    /// The slot an input is encoded with is the slot it writes.
    #[test]
    fn the_plan_slot_encodes_its_bytes() {
        let mut rng = commonware_utils::test_rng();
        for _ in 0..64 {
            let slot: [u8; PLAN_SLOT_BYTES] =
                random_bytes(&mut rng, PLAN_SLOT_BYTES).try_into().unwrap();
            let mut out = [0u8; PLAN_SLOT_BYTES];
            NetFaultsExt::decode_slot(&slot).encode_slot(&mut out);
            assert_eq!(out, slot);
        }
    }

    /// The empty input runs the database-adapter target's baseline: no clog,
    /// no slow link, and every check measured.
    #[test]
    fn the_empty_input_runs_the_fault_free_baseline() {
        let input = decode(&[]);
        assert!(input.clogs.is_empty() && input.slow.is_empty() && input.heal_at_gst);
        let baseline = run_stateful_db_restarts(input.inner.clone());
        let (report, spells) = run(input);
        assert!(report.measured(), "{report}");
        assert_eq!((report.held, report.slowed, spells), (0, 0, 0), "{report}");
        assert_eq!(report.run, baseline);
    }

    /// Without plans, every adapter's run is the database-adapter target's run
    /// on the same input (both pruned and unpruned, including I16 and the
    /// storage plan both draw from it): the hooks change nothing outside an
    /// armed run.
    #[test_group("slow")]
    #[test]
    fn a_run_without_plans_is_the_database_adapter_run() {
        use crate::stateful::liveness::LivenessOutcome;

        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        for (index, database) in DatabaseKind::ALL.into_iter().enumerate() {
            for prune_disabled in [false, true] {
                let mut base = inner(database, 3, 2, index as u8);
                if prune_disabled {
                    base.prune = None;
                }
                let (report, _) = run(NetFaults {
                    inner: base.clone(),
                    clogs: ClogPlan::default(),
                    slow: SlowPlan::default(),
                    heal_at_gst: true,
                });
                assert_eq!(report.run, run_stateful_db_restarts(base), "{report}");
                assert_eq!((report.held, report.slowed), (0, 0), "{report}");
                // A storage plan that flipped a bit of its victim's storage,
                // left it down, or had a failure undelivered at GST leaves the
                // victim out of I16.
                let unwatched = crate::stateful::storage_io::seams::last().is_some_and(|summary| {
                    summary.flipped.is_some() || summary.down.is_some() || summary.pending
                });
                let expected = if unwatched { 3 } else { 4 };
                if prune_disabled {
                    assert!(
                        matches!(
                            report.run.liveness,
                            LivenessOutcome::Checked { watched, .. } if watched == expected
                        ),
                        "{report}"
                    );
                }
            }
        }
    }

    /// R28 under per-node settings: a run without plans whose nodes run
    /// mixed handoff decisions and stretched timers
    /// ([`ClusterSettings::MIXED`]) is the database-adapter run under the
    /// same settings.
    #[test]
    fn a_run_without_plans_matches_under_mixed_settings() {
        let _knobs = knobs::force(ClusterSettings::MIXED);
        let mut base = inner(DatabaseKind::Any, 3, 2, 1);
        base.prune = None;
        let (report, _) = run(NetFaults {
            inner: base.clone(),
            clogs: ClogPlan::default(),
            slow: SlowPlan::default(),
            heal_at_gst: true,
        });
        println!("{report}");
        assert_eq!(report.run, run_stateful_db_restarts(base), "{report}");
    }

    /// A run with node 2's receives clogged for 2 s, past GST, while the
    /// others apply heights, I15 checked, and every held receiver reporting a
    /// capacity of 2, its release paced or not (`unpaced`): the release frees
    /// more blocks than the mailbox holds.
    fn planted_run(unpaced: bool) {
        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let input = NetFaults {
            inner: inner(DatabaseKind::Any, 8, 1, 3),
            clogs: ClogPlan::new(vec![clog(2, Dir::Receive, 0, 2_000)]),
            slow: SlowPlan::default(),
            heal_at_gst: false,
        };
        let run = || input.run(run_stateful_db_restarts);
        clog::capacity(NZUsize!(2), || {
            if unpaced { clog::unpaced(run) } else { run() }
        });
    }

    /// The paced side of the I15 control: with the small mailbox the run
    /// passes.
    #[test]
    fn a_paced_release_keeps_i15_at_a_small_capacity() {
        planted_run(false);
    }

    /// Planted-fault control of I15: the same run with a release that frees
    /// everything held in one poll fails I15.
    #[test]
    #[should_panic(expected = "I15 violated")]
    fn an_unpaced_release_fails_i15() {
        planted_run(true);
    }

    /// The same input runs the same way (I6).
    #[test]
    fn a_faulted_run_is_reproducible() {
        let input = planned().remove(0);
        assert_eq!(run(input.clone()), run(input));
        let input = decode(&bytes(24, 160));
        assert_eq!(run(input.clone()), run(input));
    }

    /// An unpruned run with slow links and a clog that holds everything node
    /// 1 sends or receives for the whole clog window, longer than the run's
    /// post-GST window, healing at GST or persisting past it.
    fn degraded(heal_at_gst: bool) -> StatefulDbRestartsClogFuzzInput {
        let mut base = inner(DatabaseKind::Any, 2, 1, 3);
        base.prune = None;
        let held = u64::try_from(clog::CLOG_WINDOW.as_millis()).unwrap();
        NetFaults {
            inner: base,
            clogs: ClogPlan::new(vec![clog(1, Dir::Both, 0, held)]),
            slow: slow(2, vec![spell(1, 0, 100, 100, 1_000)]),
            heal_at_gst,
        }
    }

    /// Persistent clogs and slow links keep the run safety-only under R8 even
    /// when pruning is disabled, so a post-GST stall does not raise I16 and
    /// reports `DegradedNetwork`.
    #[test]
    fn a_persistent_degraded_network_skips_i16() {
        use crate::stateful::{
            backend::plant::{self, Reported},
            liveness::{LivenessOutcome, LivenessSkip},
        };

        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let _planted = plant::report(Reported::StallAfterGst(0));
        let report = run_stateful_db_restarts_clog(degraded(false));
        assert_eq!(
            report.run.liveness,
            LivenessOutcome::Skipped(LivenessSkip::DegradedNetwork),
            "{report}"
        );
    }

    /// Planted-fault control of I16 after a heal at GST: clogs and slow links
    /// that heal at GST leave an unpruned run held to I16 over all four
    /// nodes, and the same run with one node isolated after the heal fails
    /// with `I16 violated`. Without the heal, node 1's clog would outlast the
    /// post-GST window and fail I16; the heal gives every ordered pair the
    /// baseline link exactly once after GST.
    #[test]
    fn a_temporary_degraded_network_checks_i16() {
        use crate::stateful::{
            backend::plant::{self, Reported},
            liveness::LivenessOutcome,
        };

        let _knobs = knobs::force(ClusterSettings::DEFAULT);
        let input = degraded(true);
        let plan = input.slow.clone();
        let report = run_stateful_db_restarts_clog(input);
        slow::check_log_healed(
            &slow::log(),
            &plan,
            &slow::MARSHAL_CLASSES,
            |_, _| LINK,
            |_, _| LINK,
        );
        assert!(
            matches!(
                report.run.liveness,
                LivenessOutcome::Checked {
                    watched: 4,
                    excluded: None,
                    ..
                }
            ),
            "{report}"
        );
        let _planted = plant::report(Reported::StallAfterGst(0));
        let message = runner::failure(|| run_stateful_db_restarts_clog(degraded(true)));
        assert!(message.starts_with("I16 violated:"), "{message}");
    }

    /// The heal modes of uniformly drawn inputs of the clogged
    /// database-adapter target, by cause, as each run decides its mode under
    /// its armed plans before it starts: every reason the target checks
    /// safety only occurs, and liveness is checked on the share the draws
    /// give, within [`shares::TOLERANCE`]: healed at GST (7/8), unpruned
    /// (1/2), since a plan is armed on almost every input, with liveness-safe
    /// settings (49/64), 33.5 %.
    #[test]
    fn heal_mode_shares() {
        let shares = shares::Shares::of(shares::inputs().map(|bytes| {
            let input = StatefulDbRestartsClogFuzzInput::decode(&bytes);
            let mut mode = None;
            let _ = input.run(|inner| {
                let pipeline = inner.pipeline();
                let (_, controls) = inner.into_controls();
                mode = Some(restarts::planned_heal_mode(&controls));
                RunReport::skipped(
                    "heal-mode-shares",
                    "",
                    "",
                    pipeline,
                    false,
                    Outcome::Timeout,
                    LivenessOutcome::Skipped(LivenessSkip::SkippedRun),
                )
            });
            mode.expect("every run decides its mode")
        }));
        println!("{shares}");
        for cause in [
            "progress",
            "degraded-network",
            "prune-enabled",
            "aggressive-knobs",
        ] {
            assert!(shares.percent(cause) > 0.0, "{cause}: {shares}");
        }
        shares.assert_near(
            "progress",
            100.0 * (7.0 / 8.0) * (1.0 / 2.0) * (49.0 / 64.0),
        );
    }
}
