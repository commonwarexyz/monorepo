//! One crash of an honest node under a cut, before GST, drawn from the
//! input's tail bytes.
//!
//! A `_crash` target decodes its input as [`Crashed`] and runs its entry with
//! the crash armed (see [`Crashed::run`]); the standard disrupter runner reads it
//! with [`armed`] and turns it into a [`Plan`]. The crash takes no byte from the
//! inner decoder, so every input of the inner type decodes to the same value
//! here, as with [`commonware_consensus_fuzz_core::clog::Clogged`].
//!
//! The schedule has Blackout's shape: the cluster runs connected, a cut starts,
//! one honest node on a side without a quorum crashes, it restarts on its own
//! storage behind the cut, and the network heals at GST. The connected lead-in
//! is paced by the victim's progress rather than by time: the cut starts once
//! the victim has delivered the heights its drawn lead-in names, so that the
//! crash meets a node with state, or at [`MAX_START`] when it has not. Before the crash that
//! node's application may be slow to acknowledge, so that the node crashes with
//! deliveries its marshal has not processed and replays them after the restart.
//!
//! [`Crashed::run_on_hosts`] runs the same schedule with the victim on a
//! simulated machine of its own ([`VictimHost`]): its crash is `Host::crash`,
//! which stops every task of the host at once, and the runtime keeps all,
//! part or none of each write the crash finds unsynced under a torn plan
//! drawn per crash.
//!
//! In a run of [`Crashed::run_with_starts`] or [`Crashed::run_on_hosts`], the
//! victim's marshal starts from genesis, or from `Start::Floor` or
//! `Start::Anchor` at a low height, as [`start_mode`] draws from the input's
//! bytes; under [`Crashed::run`] it starts from genesis. A floor or anchor
//! start first runs the victim from genesis on partitions of its own for at
//! most [`BOOTSTRAP_CAP`], until the cluster has finalized that height, then
//! starts it on its own partitions from the finalization or the block there,
//! with its Simplex engine on that finalization, as a node that joins there.
//! Every later incarnation of the victim starts from the same finalization or
//! block. When the cluster has not finalized that height by then, or when the
//! victim's voter journal lacks that finalization or holds a notarize, a
//! finalize or a certification above its view, the victim restarts from
//! genesis on the partitions it ran on, as does every later incarnation.

use super::committee;
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::types::Height;
use commonware_consensus_fuzz_core::{
    Configuration, FAULT_PHASE,
    clog::{CLOG_STEP, PLAN_TAIL_BYTES},
    hosts::{draw_plan, validator_ip},
    reach,
    torn_crash::TornCrash,
    utils::{Partition, SetPartition},
    yielding_sync,
};
use commonware_p2p::{Manager as _, Provider as _, simulated::Oracle};
use commonware_runtime::deterministic::{self, Host, World};
use commonware_utils::{Array, FuzzRng, ordered::Set};
use rand::RngExt as _;
use std::{cell::Cell, time::Duration};

/// The longest the cluster runs connected before the cut, as in Blackout. A
/// connected cluster reaches the epoch's last height within ten seconds, after
/// which a restarted node has nothing left to catch up.
pub const MAX_START: Duration = Duration::from_secs(3);

/// Lead-in steps of [`CLOG_STEP`] per height the victim delivers before the
/// cut: a drawn lead-in of `s` steps waits for `s / STEPS_PER_HEIGHT` heights,
/// rounded up, so a lead-in of zero cuts at once.
const STEPS_PER_HEIGHT: u32 = 5;

/// The longest from the cut to the crash, as in Blackout.
pub const MAX_ISOLATE: Duration = Duration::from_secs(5);

/// The longest a crashed node stays down, as in Blackout.
pub const MAX_DOWN: Duration = Duration::from_secs(3);

/// The longest the crashed node's application takes to acknowledge one
/// delivery before the crash.
pub const MAX_ACK_DELAY: Duration = Duration::from_secs(2);

/// The least time from the latest restart to GST.
pub(crate) const MIN_CUT_AFTER_RESTART: Duration = Duration::from_secs(2);

const _: () = assert!(
    MAX_START.as_millis()
        + MAX_ISOLATE.as_millis()
        + MAX_DOWN.as_millis()
        + MIN_CUT_AFTER_RESTART.as_millis()
        <= FAULT_PHASE.as_millis()
);

/// Mixed into every byte of the crash stream, so that the stream differs from
/// the clog plan's and the runtime's streams over the same bytes.
const PLAN_TAG: u8 = 0xc5;

/// Mixed into every byte of the stream of a victim host's torn plans
/// ([`VictimHost`]), so that it differs from the crash stream and the
/// runtime's stream over the same bytes.
const HOST_PLAN_TAG: u8 = 0x7b;

/// Mixed into every byte of the start-mode stream ([`start_mode`]), so that it
/// differs from the runtime's stream and the other streams over the same bytes.
pub(crate) const START_MODE_TAG: u8 = 0x6a;

/// The longest a floor or anchor start runs its victim from genesis before it
/// starts it from the finalization or the block at its height, or, past it,
/// restarts it from genesis on the same partitions, as it does when its voter
/// journal does not let it join there. The bootstrap is part of the connected
/// lead-in, which ends [`MAX_START`] after the setup.
pub(crate) const BOOTSTRAP_CAP: Duration = Duration::from_millis(1500);

const _: () = assert!(BOOTSTRAP_CAP.as_millis() < MAX_START.as_millis());

/// How the marshal of a crash victim starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CrashStartMode {
    /// From the genesis block.
    Genesis,
    /// From `Start::Floor` with the finalization at the drawn height.
    Floor,
    /// From `Start::Anchor` with the block at the drawn height.
    Anchor,
}

/// The start of a crash victim's marshal over the bytes `raw_bytes` of the
/// run's input, with the height of a floor or anchor start: genesis for empty
/// bytes, else a [`FuzzRng`] stream over the bytes, each XOR
/// [`START_MODE_TAG`], gives genesis for half its first bytes, a floor or an
/// anchor for a quarter each, and a height of 1 or 2 from its second byte. A
/// genesis start has height 0.
pub(crate) fn start_mode(raw_bytes: &[u8]) -> (CrashStartMode, Height) {
    #[cfg(test)]
    if let Some(planted) = seams::PLANTED_START.get() {
        return planted;
    }
    if raw_bytes.is_empty() {
        return (CrashStartMode::Genesis, Height::zero());
    }
    let mut stream = FuzzRng::new(raw_bytes.iter().map(|byte| byte ^ START_MODE_TAG).collect());
    let mode = match stream.random::<u8>() % 4 {
        0 | 1 => return (CrashStartMode::Genesis, Height::zero()),
        2 => CrashStartMode::Floor,
        _ => CrashStartMode::Anchor,
    };
    (mode, Height::new(1 + u64::from(stream.random::<u8>() % 2)))
}

/// One crash, as drawn: the run is connected after its setup until the victim
/// has delivered the heights `start` names, one per five clog steps, or for
/// [`MAX_START`] at most, a cut starts, an honest node on a side of the cut
/// without a quorum crashes
/// `isolate` later and restarts on its own storage `down` after that, before
/// GST. `Crash::plan` picks the cut and the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Crash {
    /// Picks the crashed node among the honest nodes the cut leaves without a
    /// quorum, modulo their number.
    pub node: u8,
    /// Picks the cut among the cuts that leave an honest node without a quorum,
    /// modulo their number, when the input's own cut leaves none (or it has none).
    pub cut: u8,
    /// The run's connected lead-in, drawn as a time: the victim's heights to
    /// deliver before the cut, one per five steps of [`CLOG_STEP`], rounded
    /// up.
    pub start: Duration,
    /// The time from the cut to the crash.
    pub isolate: Duration,
    /// How long the node stays down.
    pub down: Duration,
    /// How long the node's application takes to acknowledge one delivery
    /// before the crash; zero acknowledges each at once.
    pub ack_delay: Duration,
}

/// The schedule of a crash run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Plan {
    /// The participant index of the crashed node.
    pub(crate) victim: usize,
    /// The cut the run holds from the end of the lead-in to GST.
    pub(crate) cut: SetPartition,
    /// The heights the victim delivers, connected, before the cut, waited for
    /// at most [`MAX_START`] from the end of the setup.
    pub(crate) lead_in: u64,
    /// The time from the cut to the crash.
    pub(crate) isolate: Duration,
    /// How long the node stays down.
    pub(crate) down: Duration,
    /// How long the node's application takes to acknowledge one delivery
    /// before the crash.
    pub(crate) ack_delay: Duration,
}

impl Crash {
    /// The crash of the fuzzer's input `data`: none for the empty input, else a
    /// [`FuzzRng`] stream over the last [`PLAN_TAIL_BYTES`] bytes, each XOR a tag,
    /// gives uniform node and cut bytes, a lead-in of 0 to [`MAX_START`], a time
    /// to the crash of 0 to [`MAX_ISOLATE`], a downtime of one step to
    /// [`MAX_DOWN`] and an acknowledgement delay of 0 to [`MAX_ACK_DELAY`], all in
    /// steps of [`CLOG_STEP`].
    pub fn draw(data: &[u8]) -> Option<Self> {
        if data.is_empty() {
            return None;
        }
        let tail = &data[data.len().saturating_sub(PLAN_TAIL_BYTES)..];
        let mut stream = FuzzRng::new(tail.iter().map(|byte| byte ^ PLAN_TAG).collect());
        let node = stream.random::<u8>();
        let cut = stream.random::<u8>();
        let start = stream.random_range(0..=steps(MAX_START));
        let isolate = stream.random_range(0..=steps(MAX_ISOLATE));
        let down = stream.random_range(1..=steps(MAX_DOWN));
        let ack_delay = stream.random_range(0..=steps(MAX_ACK_DELAY));
        Some(Self {
            node,
            cut,
            start: CLOG_STEP * start,
            isolate: CLOG_STEP * isolate,
            down: CLOG_STEP * down,
            ack_delay: CLOG_STEP * ack_delay,
        })
    }

    /// The schedule of this crash on a run whose input holds `partition` before
    /// GST, under the armed committee ([`committee::armed`]): [`Self::plan_for`].
    pub(crate) fn plan(&self, partition: &Partition) -> Plan {
        self.plan_for(partition, committee::armed())
    }

    /// The schedule of this crash on a run of `committee` whose input holds
    /// `partition` before GST. The input's own cut is kept when it leaves an
    /// honest node on a side without a quorum; otherwise (no cut, or one that
    /// isolates only Byzantine nodes) the cut is drawn from the cuts that do
    /// ([`cuts`]).
    pub(crate) fn plan_for(&self, partition: &Partition, committee: Configuration) -> Plan {
        let cut = partition
            .set_partition()
            .copied()
            .filter(|cut| cut.nodes() == committee.n as usize)
            .filter(|cut| !isolated(cut, committee).is_empty())
            .unwrap_or_else(|| {
                let cuts = cuts(committee);
                cuts[usize::from(self.cut) % cuts.len()]
            });
        let victims = isolated(&cut, committee);
        Plan {
            victim: victims[usize::from(self.node) % victims.len()],
            cut,
            lead_in: u64::from(steps(self.start).div_ceil(STEPS_PER_HEIGHT)),
            isolate: self.isolate,
            down: self.down,
            ack_delay: self.ack_delay,
        }
    }
}

/// The cuts a crash of a run of `committee` draws from, each leaving an
/// honest node on a side without a quorum: of four validators, the canonical
/// four-node partitions that do; of more, the cut of each honest validator
/// alone, then the static partitions of the first [`SAMPLED_CUTS`] seeds
/// ([`committee::static_partition`]) that do.
fn cuts(committee: Configuration) -> Vec<SetPartition> {
    let n = committee.n as usize;
    if n == 4 {
        return SetPartition::N4
            .into_iter()
            .filter(|cut| !isolated(cut, committee).is_empty())
            .collect();
    }
    let alone = committee::honest(committee).map(|victim| {
        let blocks: Vec<u8> = (0..n).map(|node| u8::from(node == victim)).collect();
        SetPartition::from_blocks(&blocks)
    });
    let sampled = (0..SAMPLED_CUTS)
        .map(|seed| committee::static_partition(n, seed))
        .filter(|cut| !isolated(cut, committee).is_empty());
    alone.chain(sampled).collect()
}

/// The sampled cuts of a crash of more than four validators.
const SAMPLED_CUTS: u16 = 64;

/// The honest nodes of `committee` that `cut` leaves on a side without a
/// quorum.
fn isolated(cut: &SetPartition, committee: Configuration) -> Vec<usize> {
    let nodes = committee.n as usize;
    let quorum = committee::quorum(committee);
    committee::honest(committee)
        .filter(|node| {
            (0..nodes)
                .filter(|peer| cut.connected(*node, *peer))
                .count()
                < quorum
        })
        .collect()
}

/// The number of [`CLOG_STEP`]s in `span`.
fn steps(span: Duration) -> u32 {
    (span.as_millis() / CLOG_STEP.as_millis()) as u32
}

/// A fuzz target's input `inner` with the crash of its run.
#[derive(Clone, Debug)]
pub struct Crashed<I> {
    /// The target's own input.
    pub inner: I,
    /// The crash of the run, if any.
    pub crash: Option<Crash>,
}

impl<'a, I: Arbitrary<'a>> Crashed<I> {
    /// The crash of the fuzzer's input `data`: [`Crash::draw`], except that an
    /// input no longer than the minimum size of `I` has none, so the empty and
    /// the minimal inputs keep their baseline run.
    pub fn crash_of(data: &[u8]) -> Option<Crash> {
        if data.len() <= I::size_hint(0).0 {
            return None;
        }
        Crash::draw(data)
    }
}

impl<'a, I: Arbitrary<'a>> Arbitrary<'a> for Crashed<I> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let crash = Self::crash_of(u.peek_bytes(u.len()).unwrap_or_default());
        Ok(Self {
            inner: I::arbitrary(u)?,
            crash,
        })
    }

    fn arbitrary_take_rest(u: Unstructured<'a>) -> arbitrary::Result<Self> {
        let crash = Self::crash_of(u.peek_bytes(u.len()).unwrap_or_default());
        Ok(Self {
            inner: I::arbitrary_take_rest(u)?,
            crash,
        })
    }

    /// The lower bound of `I`; the crash reads bytes beyond those `I` needs.
    fn size_hint(depth: usize) -> (usize, Option<usize>) {
        (I::size_hint(depth).0, None)
    }

    fn try_size_hint(
        depth: usize,
    ) -> Result<(usize, Option<usize>), arbitrary::MaxRecursionReached> {
        Ok((I::try_size_hint(depth)?.0, None))
    }
}

impl<I> Crashed<I> {
    /// Runs `f` on the inner input with the crash armed on this thread; it is
    /// disarmed when `f` returns or unwinds. [`crashed_with_state`] then tells
    /// whether its crash met a victim with state.
    pub fn run<R>(self, f: impl FnOnce(I) -> R) -> R {
        let _armed = Armed::new(self.crash);
        f(self.inner)
    }

    /// [`Self::run`] with the victim's marshal started as `start_mode` draws,
    /// which `starts` tells the runner.
    pub fn run_with_starts<R>(self, f: impl FnOnce(I) -> R) -> R {
        let _armed = Armed::new(self.crash);
        let _starts = Starts::new();
        f(self.inner)
    }

    /// [`Self::run_with_starts`] with the victim of the crash on a host of its
    /// own (`VictimHost`), which `on_hosts` tells the runner.
    pub fn run_on_hosts<R>(self, f: impl FnOnce(I) -> R) -> R {
        let _armed = Armed::new(self.crash);
        let _starts = Starts::new();
        let _hosts = OnHosts::new();
        f(self.inner)
    }
}

thread_local! {
    static ARMED: Cell<Option<Crash>> = const { Cell::new(None) };
    /// Whether the armed crash runs its victim on a host of its own.
    static ON_HOSTS: Cell<bool> = const { Cell::new(false) };
    /// Whether the armed crash starts its victim's marshal as drawn.
    static STARTS: Cell<bool> = const { Cell::new(false) };
    /// Whether the crash of the last [`Crashed::run`] on this thread met a
    /// victim with state; `None` until it crashes.
    static WITH_STATE: Cell<Option<bool>> = const { Cell::new(None) };
}

/// Arms a crash for the life of the guard.
struct Armed;

impl Armed {
    fn new(crash: Option<Crash>) -> Self {
        ARMED.set(crash);
        WITH_STATE.set(None);
        Self
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        ARMED.set(None);
    }
}

/// The crash armed on this thread, if any.
pub(crate) fn armed() -> Option<Crash> {
    ARMED.get()
}

/// Runs the victim on a host of its own for the life of the guard, which
/// restores the setting it found.
struct OnHosts(bool);

impl OnHosts {
    fn new() -> Self {
        Self(ON_HOSTS.replace(true))
    }
}

impl Drop for OnHosts {
    fn drop(&mut self) {
        ON_HOSTS.set(self.0);
    }
}

/// Whether the crash armed on this thread runs its victim on a host of its
/// own ([`Crashed::run_on_hosts`]).
pub(crate) fn on_hosts() -> bool {
    armed().is_some() && ON_HOSTS.get()
}

/// Starts the victim's marshal as drawn for the life of the guard, which
/// restores the setting it found.
struct Starts(bool);

impl Starts {
    fn new() -> Self {
        Self(STARTS.replace(true))
    }
}

impl Drop for Starts {
    fn drop(&mut self) {
        STARTS.set(self.0);
    }
}

/// Whether the crash armed on this thread starts its victim's marshal as
/// [`start_mode`] draws ([`Crashed::run_with_starts`],
/// [`Crashed::run_on_hosts`]).
pub(crate) fn starts() -> bool {
    armed().is_some() && STARTS.get()
}

/// The host of a crash victim on a run on hosts: every incarnation of the
/// victim runs on it. Its crash is `Host::crash`, which stops every task of
/// the host at once and settles its storage under the host's torn plan, and
/// the network resets the victim's peer sets in the same step, so the traffic
/// in flight to and from it is discarded. The plans come from the input's
/// bytes, each XOR [`HOST_PLAN_TAG`], one drawn and armed when the host starts
/// and at each restart ([`draw_plan`]), as on the core host layer.
pub(crate) struct VictimHost {
    host: Host,
    /// The root context of the running incarnation; `None` while it is down.
    context: Option<deterministic::Context>,
    plans: FuzzRng,
    plan: TornCrash,
}

impl VictimHost {
    /// Starts the host of validator `victim` in `world`, with the first plan
    /// drawn from `raw` armed.
    pub(crate) fn start(world: &World, victim: usize, raw: &[u8]) -> Self {
        let host = world.host(validator_ip(victim));
        let context = host.context();
        let mut plans = FuzzRng::new(raw.iter().map(|byte| byte ^ HOST_PLAN_TAG).collect());
        let plan = next_plan(&mut plans);
        plan.arm(&context);
        Self {
            host,
            context: Some(context),
            plans,
            plan,
        }
    }

    /// The root context of the running incarnation, `None` while the host is
    /// down.
    pub(crate) fn running(&self) -> Option<&deterministic::Context> {
        self.context.as_ref()
    }

    /// The root context of the running incarnation.
    ///
    /// # Panics
    ///
    /// Panics while the host is down.
    pub(crate) fn context(&self) -> &deterministic::Context {
        self.context.as_ref().expect("the crash victim's host runs")
    }

    /// Waits the plan's wait on `clock`, then crashes the host of `victim`
    /// behind the reset of its peer sets in `oracle`, and records a torn
    /// crash. Returns the plan the crash ran under. Call it from the
    /// orchestration future or from a task of another host.
    pub(crate) async fn crash<K: Array>(
        &mut self,
        clock: &deterministic::Context,
        oracle: &Oracle<K, deterministic::Context>,
        victim: &K,
    ) -> TornCrash {
        self.plan.wait(clock).await;
        assert!(
            self.context.take().is_some(),
            "the crash victim's host crashed while down"
        );
        self.host.crash();
        oracle.control(victim.clone()).reset_peer_sets();
        if self.plan.torn {
            reach::record(reach::labels::fault::TORN_CRASH_ACTIVE);
        }
        self.plan
    }

    /// Restarts the crashed host on the storage its crash settled, with the
    /// next plan drawn and armed, and returns the host's new root context. The
    /// victim still tracks no peer set, so the network reaches nothing through
    /// it until [`track`].
    pub(crate) fn restart(&mut self) -> &deterministic::Context {
        let context = self.host.restart();
        self.plan = next_plan(&mut self.plans);
        self.plan.arm(&context);
        self.context.insert(context)
    }
}

/// Tracks the validators' peer set again through the own manager of
/// `participants[victim]` in `oracle`, once its restarted incarnation has
/// registered every channel, which revokes every sender of the previous one.
///
/// # Panics
///
/// Panics when the network has stopped, or when the victim does not track the
/// validators' peer set afterwards.
pub(crate) async fn track<K: Array>(
    oracle: &Oracle<K, deterministic::Context>,
    participants: &[K],
    victim: usize,
) {
    let peers = Set::from_iter_dedup(participants.iter().cloned());
    let mut manager = oracle.control(participants[victim].clone()).manager();
    #[cfg(test)]
    seams::TRACKED_AT_REJOIN.set(Some(manager.peer_set(0).await.is_some()));
    assert!(
        manager.track(0, peers.clone()).accepted(),
        "the network stopped before the crash victim restarted"
    );
    // The network handles commands in order, so the read sees the track above.
    let tracked = manager.peer_set(0).await;
    assert!(
        tracked.is_some_and(|tracked| tracked.primary == peers),
        "the crash victim does not track the validators after its restart"
    );
}

/// The next torn plan of a victim host from `plans` ([`draw_plan`]), or the
/// plan `seams::force_host_plan` forces.
fn next_plan(plans: &mut FuzzRng) -> TornCrash {
    #[cfg(test)]
    if let Some(plan) = seams::FORCED_HOST_PLAN.get() {
        return plan;
    }
    draw_plan(plans, yielding_sync::turns())
}

/// Test seams: the torn plan of every victim host, what a victim tracked
/// when it rejoined, and the start of every victim's marshal.
#[cfg(test)]
pub(crate) mod seams {
    use super::CrashStartMode;
    use commonware_consensus::types::Height;
    use commonware_consensus_fuzz_core::torn_crash::TornCrash;
    use std::cell::Cell;

    thread_local! {
        pub(super) static FORCED_HOST_PLAN: Cell<Option<TornCrash>> = const { Cell::new(None) };
        /// Whether the last crash victim to rejoin on this thread tracked a
        /// peer set right before it did; `None` until one rejoins.
        pub(crate) static TRACKED_AT_REJOIN: Cell<Option<bool>> = const { Cell::new(None) };
        /// The start [`super::start_mode`] gives on this thread in place of
        /// the drawn one.
        pub(super) static PLANTED_START: Cell<Option<(CrashStartMode, Height)>> =
            const { Cell::new(None) };
    }

    /// Makes [`super::start_mode`] give `mode` at `height` on this thread while
    /// the guard lives, also on unwind; the guard restores the start it found.
    pub(crate) fn plant_start_mode(mode: CrashStartMode, height: Height) -> impl Drop {
        struct Planted(Option<(CrashStartMode, Height)>);
        impl Drop for Planted {
            fn drop(&mut self) {
                PLANTED_START.set(self.0);
            }
        }
        Planted(PLANTED_START.replace(Some((mode, height))))
    }

    /// [`plant_start_mode`] of a genesis start, unless a start is planted
    /// already, which the guard then keeps.
    pub(crate) fn genesis_unless_planted() -> impl Drop {
        let planted = PLANTED_START
            .get()
            .unwrap_or((CrashStartMode::Genesis, Height::zero()));
        plant_start_mode(planted.0, planted.1)
    }

    /// Forces `plan` on every victim host this thread starts or restarts
    /// while the guard lives.
    pub(crate) fn force_host_plan(plan: TornCrash) -> impl Drop {
        struct Forced;
        impl Drop for Forced {
            fn drop(&mut self) {
                FORCED_HOST_PLAN.set(None);
            }
        }
        FORCED_HOST_PLAN.set(Some(plan));
        Forced
    }
}

/// Records, at the crash, whether its victim had delivered a block above
/// genesis.
pub(crate) fn note_crash(with_state: bool) {
    WITH_STATE.set(Some(with_state));
}

/// Whether the crash of the last [`Crashed::run`] on this thread met a victim
/// that had delivered a block above the genesis anchor; `None` when that run
/// crashed nothing. It stays readable after the run.
pub fn crashed_with_state() -> Option<bool> {
    WITH_STATE.get()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus_fuzz_core::{BYZANTINE_IDX, N4F1C3};

    #[test]
    fn draw_covers_its_ranges_before_gst() {
        let crashes: Vec<Crash> = (0u16..4000)
            .filter_map(|seed| Crash::draw(&seed.to_le_bytes()))
            .collect();
        assert_eq!(crashes.len(), 4000);
        assert_eq!(Crash::draw(&[]), None);
        assert_eq!(Crash::draw(&[7, 9]), Crash::draw(&[7, 9]));
        for crash in &crashes {
            assert!(crash.start <= MAX_START, "{crash:?}");
            assert!(crash.isolate <= MAX_ISOLATE, "{crash:?}");
            assert!(!crash.down.is_zero() && crash.down <= MAX_DOWN, "{crash:?}");
            assert!(
                crash.start + crash.isolate + crash.down + MIN_CUT_AFTER_RESTART <= FAULT_PHASE,
                "{crash:?}"
            );
        }
        assert!(crashes.iter().any(|crash| crash.start.is_zero()));
        assert!(crashes.iter().any(|crash| crash.start == MAX_START));
        assert!(crashes.iter().any(|crash| crash.isolate.is_zero()));
        assert!(crashes.iter().any(|crash| crash.isolate == MAX_ISOLATE));
        assert!(crashes.iter().any(|crash| crash.down == MAX_DOWN));
        assert!(crashes.iter().all(|crash| crash.ack_delay <= MAX_ACK_DELAY));
        assert!(crashes.iter().any(|crash| crash.ack_delay.is_zero()));
        assert!(crashes.iter().any(|crash| crash.ack_delay == MAX_ACK_DELAY));
    }

    /// Every plan crashes an honest node that its cut leaves on a side of fewer
    /// than three nodes; a sampled cut that does so is kept, and every honest
    /// node and every such cut is reachable.
    #[test]
    fn plan_crashes_an_honest_node_on_a_side_without_a_quorum() {
        let side = |cut: &SetPartition, node: usize| {
            (0..4).filter(|peer| cut.connected(node, *peer)).count()
        };
        let partitions = std::iter::once(Partition::Connected)
            .chain((1..SetPartition::N4.len()).map(|idx| Partition::Static(SetPartition::n4(idx))));
        let mut victims = std::collections::BTreeSet::new();
        let mut cuts = std::collections::BTreeSet::new();
        for partition in partitions {
            for node in 0..=u8::MAX {
                for cut in 0..=u8::MAX {
                    let crash = Crash {
                        node,
                        cut,
                        start: Duration::ZERO,
                        isolate: Duration::ZERO,
                        down: CLOG_STEP,
                        ack_delay: Duration::ZERO,
                    };
                    let plan = crash.plan(&partition);
                    assert_ne!(plan.victim, BYZANTINE_IDX, "{partition:?} {crash:?}");
                    assert!(side(&plan.cut, plan.victim) < 3, "{partition:?} {plan:?}");
                    if let Partition::Static(own) = partition
                        && own != SetPartition::n4(4)
                    {
                        assert_eq!(plan.cut, own, "{crash:?}");
                    }
                    victims.insert(plan.victim);
                    cuts.insert(format!("{:?}", plan.cut));
                }
            }
        }
        assert_eq!(victims.into_iter().collect::<Vec<_>>(), [1, 2, 3]);
        // Every cut but the trivial one and the one isolating only node 0.
        assert_eq!(cuts.len(), 13);
        assert_eq!(super::cuts(N4F1C3).len(), 13);
    }

    /// On every committee a plan crashes an honest node, never one of the
    /// first `faults`, that its cut of the committee's validators leaves on a
    /// side without a quorum, and every honest node is reachable; a cut of
    /// another size is replaced.
    #[test]
    fn plan_crashes_an_honest_node_of_every_committee() {
        for configuration in committee::COMMITTEES {
            let n = configuration.n as usize;
            let quorum = committee::quorum(configuration);
            let partitions = [
                Partition::Connected,
                Partition::Static(SetPartition::n4(1)),
                Partition::Static(committee::static_partition(n, 3)),
            ];
            let mut victims = std::collections::BTreeSet::new();
            for partition in &partitions {
                // Sixteen node bytes reach every residue of the at most five
                // victims of a cut.
                for node in 0..16 {
                    for cut in (0..=u8::MAX).step_by(7) {
                        let crash = Crash {
                            node,
                            cut,
                            start: Duration::ZERO,
                            isolate: Duration::ZERO,
                            down: CLOG_STEP,
                            ack_delay: Duration::ZERO,
                        };
                        let plan = crash.plan_for(partition, configuration);
                        assert_eq!(plan.cut.nodes(), n, "{configuration:?} {plan:?}");
                        assert!(
                            committee::honest(configuration).contains(&plan.victim),
                            "{configuration:?} {plan:?}"
                        );
                        let side = (0..n)
                            .filter(|peer| plan.cut.connected(plan.victim, *peer))
                            .count();
                        assert!(side < quorum, "{configuration:?} {plan:?}");
                        victims.insert(plan.victim);
                    }
                }
            }
            assert_eq!(
                victims,
                committee::honest(configuration).collect(),
                "{configuration:?}"
            );
        }
    }

    /// Empty bytes start from genesis; otherwise every mode is drawn, a
    /// genesis start at height 0 and a floor or anchor start at height 1 or 2,
    /// both heights drawn for each, and the same bytes draw the same start.
    #[test]
    fn start_mode_draws_every_mode_at_a_low_height() {
        assert_eq!(start_mode(&[]), (CrashStartMode::Genesis, Height::zero()));
        let mut drawn = std::collections::BTreeSet::new();
        for seed in 0u16..512 {
            let bytes = seed.to_le_bytes();
            let (mode, height) = start_mode(&bytes);
            assert_eq!(start_mode(&bytes), (mode, height));
            match mode {
                CrashStartMode::Genesis => assert_eq!(height, Height::zero(), "{seed}"),
                CrashStartMode::Floor | CrashStartMode::Anchor => {
                    assert!((1..=2).contains(&height.get()), "{seed}: {height:?}")
                }
            }
            drawn.insert(format!("{mode:?}@{}", height.get()));
        }
        assert_eq!(
            drawn.into_iter().collect::<Vec<_>>(),
            ["Anchor@1", "Anchor@2", "Floor@1", "Floor@2", "Genesis@0"]
        );
    }

    /// A planted start overrides the draw until its guard drops, also for
    /// empty bytes.
    #[test]
    fn a_planted_start_mode_overrides_the_draw() {
        {
            let _planted = seams::plant_start_mode(CrashStartMode::Anchor, Height::new(2));
            assert_eq!(start_mode(&[]), (CrashStartMode::Anchor, Height::new(2)));
        }
        assert_eq!(start_mode(&[]), (CrashStartMode::Genesis, Height::zero()));
    }

    /// Only a run that starts as drawn arms the draw: [`Crashed::run`] keeps
    /// the genesis start, and no run arms it without a crash or after it ends.
    #[test]
    fn only_the_start_runs_arm_the_drawn_start() {
        let crash = Crashed::<[u8; 4]>::crash_of(&[1, 2, 3, 4, 5]);
        let crashed = |crash| Crashed { inner: (), crash };
        assert!(!starts());
        assert!(!crashed(crash).run(|()| starts()));
        assert!(crashed(crash).run_with_starts(|()| starts()));
        assert!(crashed(crash).run_on_hosts(|()| starts()));
        assert!(!crashed(None).run_with_starts(|()| starts()));
        assert!(!starts());
    }

    #[test]
    fn minimal_input_has_no_crash() {
        assert_eq!(Crashed::<[u8; 4]>::crash_of(&[1, 2, 3, 4]), None);
        assert!(Crashed::<[u8; 4]>::crash_of(&[1, 2, 3, 4, 5]).is_some());
    }
}
