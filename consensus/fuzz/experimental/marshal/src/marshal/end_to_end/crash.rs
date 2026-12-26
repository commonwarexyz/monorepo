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

use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus::simplex::marshal::mocks::harness::NUM_VALIDATORS;
use commonware_consensus_fuzz_core::{
    BYZANTINE_IDX, FAULT_PHASE,
    clog::{CLOG_STEP, PLAN_TAIL_BYTES},
    utils::{Partition, SetPartition},
};
use commonware_utils::{Faults as _, FuzzRng, N3f1};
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
    /// GST. The input's own cut is kept when it leaves an honest node on a side
    /// without a quorum; otherwise (no cut, or one that isolates only the
    /// Byzantine node) the cut is drawn from the cuts that do.
    pub(crate) fn plan(&self, partition: &Partition) -> Plan {
        let cut = partition
            .set_partition()
            .copied()
            .filter(|cut| !isolated(cut).is_empty())
            .unwrap_or_else(|| {
                let cuts: Vec<SetPartition> = SetPartition::N4
                    .into_iter()
                    .filter(|cut| !isolated(cut).is_empty())
                    .collect();
                cuts[usize::from(self.cut) % cuts.len()]
            });
        let victims = isolated(&cut);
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

/// The honest nodes that `cut` leaves on a side without a quorum.
fn isolated(cut: &SetPartition) -> Vec<usize> {
    let nodes = NUM_VALIDATORS as usize;
    let quorum = N3f1::quorum(commonware_utils::NZU32!(
        u32::try_from(nodes).expect("committee size fits in u32")
    )) as usize;
    (0..nodes)
        .filter(|node| *node != BYZANTINE_IDX)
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
}

thread_local! {
    static ARMED: Cell<Option<Crash>> = const { Cell::new(None) };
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
    }

    #[test]
    fn minimal_input_has_no_crash() {
        assert_eq!(Crashed::<[u8; 4]>::crash_of(&[1, 2, 3, 4]), None);
        assert!(Crashed::<[u8; 4]>::crash_of(&[1, 2, 3, 4, 5]).is_some());
    }
}
