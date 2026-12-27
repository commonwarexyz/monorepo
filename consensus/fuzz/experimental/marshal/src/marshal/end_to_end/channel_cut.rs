//! Channel cuts of the Marshal compound and multi-epoch targets: the isolation
//! of single P2P channels of honest validators, drawn from the input's fault
//! envelope.
//!
//! A run draws one [`ChannelCutPlan`] ([`ChannelCutPlan::draw_marshal`]) over
//! the raw bytes of its disrupter input, each XOR [`MARSHAL_CHANNEL_CUT_TAG`];
//! an input whose fault envelope has no axis, the empty input included, draws
//! none. The plan cuts a strict
//! non-empty subset of the five channels of an honest validator: block
//! backfill ([`Channel::MarshalBackfill`], P2P channel 1), the broadcast of
//! blocks or shards ([`Channel::BlockRelay`], P2P channel 2), votes and
//! proposals ([`Channel::Pending`], 3), certificates ([`Channel::Recovered`],
//! 4) and certificate backfill ([`Channel::Resolver`], 5). The Byzantine
//! node's receivers are never wrapped.
//!
//! The compound runner admits the plan into the run's fault budget
//! ([`admit`]): a persistent cut makes the run safety-only, a temporary cut
//! makes each honest target [`Fault::ChannelCut`] until GST. It then runs the
//! target with the plan armed on its thread ([`arm`]), as `crash` arms a crash.
//! The network setup of a run attaches one [`ChannelCutGate`] ([`attach`]); each
//! receiver an honest validator registers goes through [`wrap`] or
//! [`wrap_engine`], above its clog layer, so a restarted validator keeps the
//! cut. The gate starts at setup, or at the crash's cut in a crash run, which
//! has a connected lead-in ([`activate`]). A temporary cut ends on the
//! runtime's clock at [`FAULT_PHASE`] after setup, where the clogs end
//! ([`ChannelCutGate::activate_until`]): nothing released then is dropped,
//! whichever task runs first, and the runner's GST and heal come no earlier.
//! The runner records its heal before the network heal and the heal barrier,
//! or before it releases the clogs when it reaches its targets first
//! ([`heal_temporary`]). A persistent cut holds for the whole run.

use super::{crash, invariants::Liveness};
use commonware_consensus::simplex::marshal::mocks::harness::NUM_VALIDATORS;
use commonware_consensus_fuzz_core::{
    BYZANTINE_IDX, FAULT_PHASE, FUZZ_LOG_ENV,
    channel_cut::{Channel, ChannelCutGate, ChannelCutPlan, ChannelCutReceiver, Scope},
    fault_budget::{self, Decision, Fault, FaultBudget, Lifetime, Phase},
    fault_envelope::Axes,
    ingress::Sample,
};
use commonware_p2p::{Message, Receiver};
use commonware_runtime::{Clock as _, deterministic};
use commonware_utils::{Array, FuzzRng};
use std::{
    any::Any,
    cell::{Cell, RefCell},
    num::NonZeroUsize,
    sync::Arc,
    time::SystemTime,
};

/// Mixed into the envelope's stream for the channel cut plan.
pub const MARSHAL_CHANNEL_CUT_TAG: u8 = 0x41;

/// The Byzantine participants of a Marshal run: the first one.
const FAULTS: usize = 1;

/// The drops of a gate on each channel, in [`Channel::ALL`] order.
type Drops = [usize; Channel::ALL.len()];

thread_local! {
    static ARMED: Cell<ChannelCutPlan> = const { Cell::new(ChannelCutPlan::OFF) };
    static ACTIVE: RefCell<Option<Attached>> = const { RefCell::new(None) };
    /// The drops of the gate [`heal_temporary`] released.
    static HEALED_DROPS: Cell<Option<Drops>> = const { Cell::new(None) };
}

/// The gate a run attached, with a reader of its drops on each channel and
/// the end of a temporary cut.
struct Attached {
    gate: Arc<dyn Any + Send + Sync>,
    dropped: Box<dyn Fn() -> Drops>,
    gst: SystemTime,
}

/// The plan of a run of `axes` over a disrupter input of `raw_bytes`: off
/// without an axis or without bytes, else [`ChannelCutPlan::draw_marshal`]
/// over `raw_bytes`, each XOR [`MARSHAL_CHANNEL_CUT_TAG`].
pub(crate) fn plan_of(axes: Axes, raw_bytes: &[u8]) -> ChannelCutPlan {
    #[cfg(test)]
    if let Some(plan) = seams::FORCED.get() {
        return plan;
    }
    if axes.bits() == 0 || raw_bytes.is_empty() {
        return ChannelCutPlan::OFF;
    }
    let stream = raw_bytes
        .iter()
        .map(|byte| byte ^ MARSHAL_CHANNEL_CUT_TAG)
        .collect();
    ChannelCutPlan::draw_marshal(&mut FuzzRng::new(stream))
}

/// Asks `budget`, of a run of `n` validators, for the faults of `plan`, and
/// returns the plan the run applies. A persistent cut moves the run to
/// [`Phase::SafetyOnly`], unless it is there already. A temporary cut makes
/// each of its honest targets [`Fault::ChannelCut`] until [`FAULT_PHASE`]; if
/// the budget refuses one, the run gets no cut and keeps no such fault.
pub(crate) fn admit(plan: ChannelCutPlan, budget: &mut FaultBudget, n: usize) -> ChannelCutPlan {
    if plan.is_persistent() {
        if budget.phase() != Phase::SafetyOnly {
            budget.enter(Phase::SafetyOnly);
        }
        return plan;
    }
    if !plan.is_temporary() {
        return plan;
    }
    let targets: Vec<usize> = plan
        .targets(n, FAULTS)
        .into_iter()
        .filter(|node| *node != BYZANTINE_IDX)
        .collect();
    let until_gst = Lifetime::Temporary {
        heal_by: FAULT_PHASE,
    };
    let refused = targets
        .iter()
        .filter(|node| budget.request(**node, Fault::ChannelCut, until_gst) != Decision::Granted)
        .count();
    if refused == 0 {
        return plan;
    }
    for node in targets {
        budget.healed(node, Fault::ChannelCut);
    }
    ChannelCutPlan::OFF
}

/// Arms `plan` on this thread for the life of the guard; every run inside it
/// attaches its gate ([`attach`]).
pub(crate) fn arm(plan: ChannelCutPlan) -> Armed {
    if plan.is_active() && std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("marshal channel cut: {plan}");
    }
    ARMED.set(plan);
    ACTIVE.set(None);
    HEALED_DROPS.set(None);
    Armed
}

/// The guard of [`arm`]: on drop, it disarms the plan and drops its gate. It
/// prints the active plan and its drop counts with the fuzz log and when the
/// run unwinds from a panic.
#[must_use = "the plan is disarmed when the guard drops"]
pub(crate) struct Armed;

impl Drop for Armed {
    fn drop(&mut self) {
        let plan = ARMED.replace(ChannelCutPlan::OFF);
        let attached = ACTIVE.take();
        let healed = HEALED_DROPS.take();
        if plan.is_active()
            && (std::env::var_os(FUZZ_LOG_ENV).is_some() || std::thread::panicking())
        {
            let dropped = healed.or_else(|| attached.map(|attached| (attached.dropped)()));
            eprintln!("marshal channel cut: {plan} dropped={dropped:?}");
        }
    }
}

/// The plan armed on this thread; [`ChannelCutPlan::OFF`] outside [`arm`].
pub(crate) fn armed() -> ChannelCutPlan {
    ARMED.get()
}

/// Whether the armed cut holds for the whole run, so the run checks safety
/// only.
pub(crate) fn is_persistent() -> bool {
    armed().is_persistent()
}

/// Whether the armed plan can keep every block or shard from every honest
/// node for the whole run: a persistent cut of the broadcast or shard channel,
/// or of a channel without which every view can stop before an honest leader
/// broadcasts. These are the votes; the certificates, the only channel on
/// which a node that moved ahead sends the certificate that lets the others
/// enter its view; and the certificate backfill, without which a leader that
/// misses a nullification below its view never proposes. A persistent cut of
/// only the block backfill starves no broadcast engine, so RD-1 keeps its
/// blind guard under it.
pub(crate) fn may_starve_ingress() -> bool {
    let plan = armed();
    plan.is_persistent()
        && [
            Channel::BlockRelay,
            Channel::Pending,
            Channel::Recovered,
            Channel::Resolver,
        ]
        .into_iter()
        .any(|channel| plan.channels.contains(channel))
}

/// Whether the armed plan is a temporary cut of the broadcast of blocks or
/// shards to every node.
pub(crate) fn hides_every_broadcast() -> bool {
    let plan = armed();
    plan.is_temporary() && plan.scope == Scope::All && plan.channels.contains(Channel::BlockRelay)
}

/// The sample RD-2 needs at the end of a run whose liveness is `liveness`
/// ([`check_ingress_at_end`]): one on a checked run, unless the armed plan may
/// starve every broadcast engine ([`may_starve_ingress`]) or is a temporary
/// cut of the broadcast to every node ([`hides_every_broadcast`]). A
/// safety-only run promises no progress, so it can end before any honest
/// leader's block reaches another node. The sample keeps the guard against a
/// renamed counter or a wrong node filter; drops are checked with either
/// sample whenever the check runs; a run whose congestion bursts skips it.
///
/// [`check_ingress_at_end`]: super::runner::check_ingress_at_end
pub(crate) fn end_sample(liveness: Liveness) -> Sample {
    if liveness == Liveness::Checked && !may_starve_ingress() && !hides_every_broadcast() {
        Sample::Required
    } else {
        Sample::Optional
    }
}

/// Attaches the gate of the armed plan to a run over `participants`, whose
/// first one is Byzantine, set up now on the clock of `context`: the receivers
/// [`wrap`] builds from then on go through it. A temporary cut ends at
/// [`FAULT_PHASE`] from now. The gate starts at once, except in a crash run,
/// which starts it at its cut ([`activate`]). Without an armed cut it does
/// nothing.
pub(crate) fn attach<K: Array>(context: &deterministic::Context, participants: &[K]) {
    let plan = armed();
    if !plan.is_active() {
        return;
    }
    let gate = Arc::new(ChannelCutGate::new(&plan, participants, FAULTS));
    let counted = gate.clone();
    ACTIVE.set(Some(Attached {
        gate,
        dropped: Box::new(move || Channel::ALL.map(|channel| counted.dropped_on(channel))),
        gst: context.current() + FAULT_PHASE,
    }));
    if crash::armed().is_none() {
        activate::<K>(context);
    }
}

/// The attached gate over keys `K`, if any.
fn gate<K: Array>() -> Option<Arc<ChannelCutGate<K>>> {
    ACTIVE.with_borrow(|attached| {
        attached.as_ref().map(|attached| {
            attached
                .gate
                .clone()
                .downcast::<ChannelCutGate<K>>()
                .expect("the channel cut gate holds the run's keys")
        })
    })
}

/// Starts the attached gate on the clock of `context`: at setup, or at the
/// crash's cut in a crash run. A temporary cut ends at the GST [`attach`] set
/// ([`ChannelCutGate::activate_until`]). Without a gate it does nothing.
pub(crate) fn activate<K: Array>(context: &deterministic::Context) {
    let Some(gst) = ACTIVE.with_borrow(|attached| attached.as_ref().map(|attached| attached.gst))
    else {
        return;
    };
    let gate = gate::<K>().expect("an attached gate");
    if armed().is_temporary() {
        gate.activate_until(context, gst);
    } else {
        gate.activate();
    }
}

/// Heals the armed temporary cut and records the heal of every validator in
/// the armed fault budget; a persistent cut stays. Called before anything the
/// run holds is released at its heal. The run then lets the healed gate go,
/// with the runtime context its GST holds, so no context outlives the run;
/// the receivers built after it pass everything.
pub(crate) fn heal_temporary<K: Array>() {
    if !armed().is_temporary() {
        return;
    }
    let gate = gate::<K>();
    if let Some(attached) = ACTIVE.take() {
        HEALED_DROPS.set(Some((attached.dropped)()));
    }
    #[cfg(test)]
    if seams::UNHEALED.get() {
        return;
    }
    match gate {
        Some(gate) => gate.heal(),
        None => {
            for node in 0..NUM_VALIDATORS as usize {
                fault_budget::healed(node, Fault::ChannelCut);
            }
        }
    }
}

/// A receiver of an honest validator behind the attached gate, or the
/// receiver itself in a run without one.
#[derive(Debug)]
pub(crate) enum CutReceiver<K: Array, R> {
    /// No gate: the receiver itself.
    Open(R),
    /// Behind the gate.
    Cut(ChannelCutReceiver<K, R>),
}

impl<K: Array, R: Receiver<Name = K>> Receiver for CutReceiver<K, R> {
    type Error = R::Error;
    type Name = K;

    fn capacity(&self) -> NonZeroUsize {
        match self {
            Self::Open(receiver) => receiver.capacity(),
            Self::Cut(receiver) => receiver.capacity(),
        }
    }

    async fn recv(&mut self) -> Result<Message<K>, Self::Error> {
        match self {
            Self::Open(receiver) => receiver.recv().await,
            Self::Cut(receiver) => receiver.recv().await,
        }
    }
}

/// The receiver of honest validator `me` on `channel`, behind the attached
/// gate ([`ChannelCutReceiver`]); `receiver` itself without one.
pub(crate) fn wrap<K: Array, R>(me: &K, channel: Channel, receiver: R) -> CutReceiver<K, R> {
    match gate::<K>() {
        Some(gate) => {
            CutReceiver::Cut(ChannelCutReceiver::new(receiver, gate, me.clone(), channel))
        }
        None => CutReceiver::Open(receiver),
    }
}

/// The engine channels of honest validator `me` (votes, certificates and
/// certificate backfill) with each receiver behind the attached gate
/// ([`wrap`]); the senders are unchanged.
#[allow(clippy::type_complexity)]
pub(crate) fn wrap_engine<K: Array, S, R>(
    me: &K,
    (pending, recovered, resolver): ((S, R), (S, R), (S, R)),
) -> (
    (S, CutReceiver<K, R>),
    (S, CutReceiver<K, R>),
    (S, CutReceiver<K, R>),
) {
    (
        (pending.0, wrap(me, Channel::Pending, pending.1)),
        (recovered.0, wrap(me, Channel::Recovered, recovered.1)),
        (resolver.0, wrap(me, Channel::Resolver, resolver.1)),
    )
}

/// Test seams: a forced plan and a skipped heal.
#[cfg(test)]
pub(crate) mod seams {
    use super::*;

    thread_local! {
        pub(super) static FORCED: Cell<Option<ChannelCutPlan>> = const { Cell::new(None) };
        pub(super) static UNHEALED: Cell<bool> = const { Cell::new(false) };
    }

    /// The guard of [`force`] and [`leave_unhealed`]: on drop, it lifts both.
    #[must_use = "the seam resets when the guard drops"]
    pub(crate) struct Seam;

    impl Drop for Seam {
        fn drop(&mut self) {
            FORCED.set(None);
            UNHEALED.set(false);
        }
    }

    /// Makes every run draw `plan` for the life of the guard, also without an
    /// axis.
    pub(crate) fn force(plan: ChannelCutPlan) -> Seam {
        FORCED.set(Some(plan));
        Seam
    }

    /// Makes every run draw `plan` and skip the heal of a temporary cut
    /// ([`heal_temporary`]) for the life of the guard.
    pub(crate) fn leave_unhealed(plan: ChannelCutPlan) -> Seam {
        UNHEALED.set(true);
        force(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus_fuzz_core::{
        block_relay::PER_REQUEST_TAG,
        channel_cut::{CHANNEL_CUT_TAG, ChannelCutMode, ChannelMask, Direction, Scope},
        congestion::CONGESTION_TAG,
        disrupter, fault_envelope,
        gray_failure::GRAY_TAG,
        hetero::HETERO_TAG,
        knobs::KNOBS_TAG,
        rollback::ROLLBACK_TAG,
        single_node_tear::TEAR_TAG,
        sizes::SIZES_TAG,
        slow,
        storage_io::STORAGE_IO_TAG,
    };
    use std::collections::BTreeSet;

    fn temporary(channels: ChannelMask, scope: Scope, peer_select: u8) -> ChannelCutPlan {
        ChannelCutPlan::from_marshal_parts(
            ChannelCutMode::Temporary,
            channels,
            Direction::Bidirectional,
            scope,
            peer_select,
        )
    }

    fn budget() -> FaultBudget {
        FaultBudget::new(NUM_VALIDATORS as usize, FAULTS).with_barrier(FAULT_PHASE)
    }

    /// The tag differs from every other stream a Marshal run draws: the core
    /// plans, the envelope's axes and their wrappers' streams, the crash plan
    /// (0xc5), the stale disrupters of the multi-epoch target (0x3d) and the
    /// untagged bytes (0x00).
    #[test]
    fn the_tag_is_disjoint_from_every_other_stream() {
        let others = [
            0x00,
            0xc5,
            0x3d,
            CHANNEL_CUT_TAG,
            CONGESTION_TAG,
            HETERO_TAG,
            KNOBS_TAG,
            STORAGE_IO_TAG,
            PER_REQUEST_TAG,
            SIZES_TAG,
            GRAY_TAG,
            ROLLBACK_TAG,
            TEAR_TAG,
            disrupter::PLAN_TAG,
            slow::PLAN_TAG,
            commonware_consensus_fuzz_core::clog::PLAN_TAG,
            commonware_consensus_fuzz_core::simplex::STALL_TAG,
            fault_envelope::AXES_TAG,
            fault_envelope::CLOG_TAG,
            fault_envelope::SLOW_TAG,
            fault_envelope::CUT_TAG,
            fault_envelope::CRASH_TAG,
            fault_envelope::CLOG_TAG ^ commonware_consensus_fuzz_core::clog::PLAN_TAG,
            fault_envelope::SLOW_TAG ^ slow::PLAN_TAG,
            fault_envelope::CRASH_TAG ^ 0xc5,
        ];
        assert!(!others.contains(&MARSHAL_CHANNEL_CUT_TAG));
        let distinct: BTreeSet<u8> = others.iter().copied().collect();
        assert_eq!(distinct.len(), others.len());
    }

    /// A run without an axis draws no cut, whatever its bytes; a run with one
    /// draws [`ChannelCutPlan::draw_marshal`] over its bytes XOR the tag, and
    /// the empty bytes draw no cut.
    #[test]
    fn a_run_without_an_axis_draws_no_cut() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        assert_eq!(plan_of(Axes::new(0), &bytes), ChannelCutPlan::OFF);
        for axes in 0..=7 {
            assert_eq!(plan_of(Axes::new(axes), &[]), ChannelCutPlan::OFF);
        }
        for axes in 1..=7 {
            for first in 0..=u8::MAX {
                let raw = [first, first.wrapping_mul(37)];
                let tagged = raw.map(|byte| byte ^ MARSHAL_CHANNEL_CUT_TAG);
                assert_eq!(
                    plan_of(Axes::new(axes), &raw),
                    ChannelCutPlan::draw_marshal(&mut FuzzRng::new(tagged.to_vec()))
                );
            }
        }
    }

    /// Only a run under a persistent cut of the broadcast, the votes, the
    /// certificates or the certificate backfill may starve every broadcast
    /// engine; a persistent cut of only the block backfill, a temporary cut and
    /// an unarmed run do not.
    #[test]
    fn only_a_persistent_cut_may_starve_ingress() {
        assert!(!may_starve_ingress());
        let mask = |bits| ChannelMask::from_bits(bits);
        for (mode, channels, starves) in [
            (ChannelCutMode::Temporary, ChannelMask::BLOCK_RELAY, false),
            (ChannelCutMode::Temporary, ChannelMask::PENDING, false),
            (ChannelCutMode::Temporary, ChannelMask::RECOVERED, false),
            (ChannelCutMode::Temporary, ChannelMask::RESOLVER, false),
            (ChannelCutMode::Persistent, ChannelMask::BLOCK_RELAY, true),
            (ChannelCutMode::Persistent, ChannelMask::PENDING, true),
            (ChannelCutMode::Persistent, ChannelMask::RECOVERED, true),
            (ChannelCutMode::Persistent, ChannelMask::RESOLVER, true),
            (ChannelCutMode::Persistent, mask(0b1_0010), true),
            (ChannelCutMode::Persistent, mask(0b1_0110), true),
            (
                ChannelCutMode::Persistent,
                ChannelMask::MARSHAL_BACKFILL,
                false,
            ),
        ] {
            let _armed = arm(ChannelCutPlan::from_marshal_parts(
                mode,
                channels,
                Direction::Inbound,
                Scope::SingleHonest,
                0,
            ));
            assert_eq!(may_starve_ingress(), starves, "{mode:?} {channels:?}");
        }
        assert!(!may_starve_ingress());
    }

    /// `end_sample` asks for a sample only under `Liveness::Checked` and a plan
    /// that neither may starve every broadcast engine nor cuts the broadcast to
    /// every node: never under `Liveness::SafetyOnly`, and under
    /// `Liveness::Checked` with a temporary cut of the broadcast to fewer nodes,
    /// a temporary cut of another channel to every node, or a persistent cut of
    /// only the block backfill.
    #[test]
    fn only_a_checked_run_needs_an_end_sample() {
        assert_eq!(end_sample(Liveness::Checked), Sample::Required);
        assert_eq!(end_sample(Liveness::SafetyOnly), Sample::Optional);
        for (mode, channels, scope, checked) in [
            (
                ChannelCutMode::Temporary,
                ChannelMask::BLOCK_RELAY,
                Scope::PairHonest,
                Sample::Required,
            ),
            (
                ChannelCutMode::Temporary,
                ChannelMask::RECOVERED,
                Scope::All,
                Sample::Required,
            ),
            (
                ChannelCutMode::Persistent,
                ChannelMask::RECOVERED,
                Scope::SingleHonest,
                Sample::Optional,
            ),
            (
                ChannelCutMode::Persistent,
                ChannelMask::MARSHAL_BACKFILL,
                Scope::All,
                Sample::Required,
            ),
        ] {
            let _armed = arm(ChannelCutPlan::from_marshal_parts(
                mode,
                channels,
                Direction::Inbound,
                scope,
                0,
            ));
            let case = format!("{mode:?} {channels:?} {scope:?}");
            assert_eq!(end_sample(Liveness::Checked), checked, "{case}");
            assert_eq!(end_sample(Liveness::SafetyOnly), Sample::Optional, "{case}");
        }
        assert_eq!(end_sample(Liveness::Checked), Sample::Required);
    }

    /// A temporary cut of the broadcast to every node, alone or with the block
    /// backfill and in every direction, needs no end-of-run sample on a checked
    /// run; the same cut to fewer nodes and a temporary cut of only the block
    /// backfill to every node do.
    #[test]
    fn a_temporary_cut_of_every_broadcast_needs_no_end_sample() {
        assert!(!hides_every_broadcast());
        for (channels, direction, scope, hides) in [
            (
                ChannelMask::BLOCK_RELAY,
                Direction::Inbound,
                Scope::All,
                true,
            ),
            (
                ChannelMask::BLOCK_RELAY,
                Direction::Outbound,
                Scope::All,
                true,
            ),
            (
                ChannelMask::from_bits(0b1_1000),
                Direction::Bidirectional,
                Scope::All,
                true,
            ),
            (
                ChannelMask::BLOCK_RELAY,
                Direction::Inbound,
                Scope::HalfHonest,
                false,
            ),
            (
                ChannelMask::MARSHAL_BACKFILL,
                Direction::Inbound,
                Scope::All,
                false,
            ),
        ] {
            let _armed = arm(ChannelCutPlan::from_marshal_parts(
                ChannelCutMode::Temporary,
                channels,
                direction,
                scope,
                0,
            ));
            let case = format!("{channels:?} {direction:?} {scope:?}");
            assert_eq!(hides_every_broadcast(), hides, "{case}");
            let sample = if hides {
                Sample::Optional
            } else {
                Sample::Required
            };
            assert_eq!(end_sample(Liveness::Checked), sample, "{case}");
        }
        assert!(!hides_every_broadcast());
    }

    /// Control of the blind guard: with the sample `end_sample(Liveness::Checked)`
    /// asks for under a persistent cut of only the block backfill, which leaves
    /// every broadcast open, an RD-2 check over metrics without the decode
    /// counter fails as blind.
    #[test]
    fn a_backfill_cut_keeps_the_blind_guard() {
        let _armed = arm(ChannelCutPlan::from_marshal_parts(
            ChannelCutMode::Persistent,
            ChannelMask::MARSHAL_BACKFILL,
            Direction::Inbound,
            Scope::All,
            0,
        ));
        let message = std::panic::catch_unwind(|| {
            commonware_consensus_fuzz_core::ingress::check_no_dropped(
                "RD-2",
                "",
                end_sample(Liveness::Checked),
                |_| true,
            );
        })
        .expect_err("a missing counter is blind");
        let message = message
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(message.starts_with("RD-2 blind"), "{message}");
    }

    /// A persistent cut moves the budget to safety-only, also when it is there
    /// already, and asks for no fault.
    #[test]
    fn a_persistent_cut_makes_the_run_safety_only() {
        let plan = ChannelCutPlan::from_marshal_parts(
            ChannelCutMode::Persistent,
            ChannelMask::select_marshal(31),
            Direction::Inbound,
            Scope::HalfHonest,
            2,
        );
        for safety_only in [false, true] {
            let mut budget = budget();
            if safety_only {
                budget.enter(Phase::SafetyOnly);
            }
            assert_eq!(admit(plan, &mut budget, 4), plan);
            assert_eq!(budget.phase(), Phase::SafetyOnly);
            assert_eq!(budget.granted(), 0);
        }
    }

    /// A temporary cut makes each honest target channel-cut until GST and
    /// leaves the Byzantine node out, the all scope included; the heal of every
    /// node clears the faults.
    #[test]
    fn a_temporary_cut_asks_for_its_honest_targets() {
        let cases = [
            (
                temporary(ChannelMask::BLOCK_RELAY, Scope::SingleHonest, 0),
                vec![1],
            ),
            (
                temporary(ChannelMask::RESOLVER, Scope::SingleHonest, 2),
                vec![3],
            ),
            (
                temporary(ChannelMask::MARSHAL_BACKFILL, Scope::All, 0),
                vec![1, 2, 3],
            ),
        ];
        for (plan, targets) in cases {
            let mut budget = budget();
            assert_eq!(admit(plan, &mut budget, 4), plan);
            assert_eq!(budget.phase(), Phase::PreGst);
            for node in 0..4 {
                let faults = budget.faults(node);
                assert_eq!(
                    faults.contains(&Fault::ChannelCut),
                    targets.contains(&node),
                    "{plan} {node}"
                );
            }
            for node in 0..4 {
                budget.healed(node, Fault::ChannelCut);
            }
            budget.enter(Phase::HealBarrier);
            budget.enter(Phase::MeasuredProgress);
        }
    }

    /// A temporary cut the budget refuses leaves the run without a cut and
    /// without a channel-cut fault; an off plan asks for nothing.
    #[test]
    fn a_refused_cut_is_dropped() {
        let plan = temporary(ChannelMask::PENDING, Scope::All, 0);
        let mut early = FaultBudget::new(4, FAULTS).with_barrier(FAULT_PHASE / 2);
        assert_eq!(admit(plan, &mut early, 4), ChannelCutPlan::OFF);
        for node in 0..4 {
            assert!(!early.faults(node).contains(&Fault::ChannelCut));
        }
        let mut budget = budget();
        assert_eq!(
            admit(ChannelCutPlan::OFF, &mut budget, 4),
            ChannelCutPlan::OFF
        );
        assert_eq!((budget.granted(), budget.phase()), (0, Phase::PreGst));
    }

    /// Without an armed cut nothing attaches and every receiver is the
    /// receiver itself.
    #[test]
    fn an_unarmed_run_wraps_nothing() {
        use commonware_cryptography::{Signer as _, ed25519};
        use commonware_runtime::Runner as _;
        let keys: Vec<ed25519::PublicKey> = (0..4u64)
            .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
            .collect();
        deterministic::Runner::default().start(|context| async move {
            assert_eq!(armed(), ChannelCutPlan::OFF);
            attach(&context, &keys);
            assert!(gate::<ed25519::PublicKey>().is_none());
            let wrapped = wrap(&keys[1], Channel::Pending, ());
            assert!(matches!(wrapped, CutReceiver::Open(())));
            heal_temporary::<ed25519::PublicKey>();
        });
    }
}
