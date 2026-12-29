//! Congestion for the composable input format: bandwidth and backlog limits of
//! the simulated network, and unpaced unclog bursts. [`CongestionExt`] draws a
//! run's [`CongestionPlan`] (`specs/composable-fuzz-input-format.md`, Section
//! 3.13); [`apply`] and [`clear`] put the plan's limits on the network and take
//! them off.
//!
//! The simulated network keys both limits by node. A bandwidth limit caps a
//! node's egress, its ingress or both, in bytes per second, and a message
//! waits for a busy link behind the earlier ones. A backlog limit caps how
//! many messages a sender keeps waiting per recipient and priority, and drops
//! a message that finds its queue full; only a link that a bandwidth limit
//! keeps busy has waiting messages, so the backlog limit goes on every
//! participant and binds only where a bandwidth limit does. Removing a node's
//! last bandwidth limit finishes every transfer it held at once, so each
//! message then arrives within its link's latency: even a zero rate is lifted
//! cleanly.
//!
//! A plan has one of four modes:
//!
//! - [`CongestionMode::Off`]: no limit and no burst; the run keeps every check.
//! - [`CongestionMode::BurstOnly`]: no limit; clog releases and receiver drains
//!   go out unpaced ([`crate::clog::with_burst_release`]); every check stays.
//! - [`CongestionMode::Temporary`]: the limits hold from the fault onset to
//!   GST, where [`clear`] lifts them before the heal; every check stays.
//! - [`CongestionMode::Persistent`]: the limits hold for the whole run, so
//!   progress is not promised and the run checks safety only.

use crate::{
    Configuration, bounds,
    fault_budget::{self, Fault},
    framing::{ConfigExtension, Draft},
};
use commonware_p2p::simulated::Oracle;
use commonware_runtime::deterministic;
use commonware_utils::Array;
use std::{fmt, num::NonZeroUsize};

/// The fallback tag of [`CongestionExt`].
pub const CONGESTION_TAG: u8 = 0x1f;

/// The bandwidth limits a plan picks from, in bytes per second.
pub const BANDWIDTHS: [usize; 8] = [8_000, 4_000, 2_000, 1_000, 512, 256, 64, 0];

/// The backlog limits a plan picks from, in waiting messages per recipient and
/// priority; `None` is no limit.
pub const BACKLOGS: [Option<NonZeroUsize>; 8] = [
    None,
    NonZeroUsize::new(1),
    NonZeroUsize::new(2),
    NonZeroUsize::new(4),
    NonZeroUsize::new(8),
    NonZeroUsize::new(16),
    NonZeroUsize::new(32),
    None,
];

/// The lowest ingress limit of an [`Direction::Asymmetric`] plan with a
/// nonzero bandwidth, in bytes per second.
pub const MIN_ASYMMETRIC_INGRESS: usize = 64;

/// How long the limits of a plan hold, and whether its run bursts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CongestionMode {
    /// No limit and no burst: mode selector `0..=3`.
    Off,
    /// No limit, with unpaced unclog bursts: mode selector `4`.
    BurstOnly,
    /// Limits from the fault onset to GST: mode selector `5..=6`.
    Temporary,
    /// Limits for the whole run: mode selector `7`.
    Persistent,
}

/// Which participants get the bandwidth limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// One honest participant.
    SingleHonest,
    /// Two honest participants, or every honest one when there are fewer.
    PairHonest,
    /// A quorum of participants.
    Majority,
    /// Every participant.
    All,
}

/// Which side of a limited participant the bandwidth limit caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Egress and ingress, at the same rate.
    Both,
    /// Ingress only: a slow consumer.
    IngressOnly,
    /// Egress only: a congested sender.
    EgressOnly,
    /// Egress at the rate and ingress at a quarter of it, at least
    /// [`MIN_ASYMMETRIC_INGRESS`]; both zero at a zero rate.
    Asymmetric,
}

/// The congestion of a run (see the module documentation). The default plan
/// is [`CongestionPlan::OFF`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CongestionPlan {
    /// How long the limits hold.
    pub mode: CongestionMode,
    /// Which participants get the bandwidth limit.
    pub scope: Scope,
    /// Which side of them it caps.
    pub direction: Direction,
    /// The bandwidth limit, in bytes per second.
    pub bandwidth: usize,
    /// The backlog limit of every participant; `None` is no limit.
    pub backlog: Option<NonZeroUsize>,
    /// Where the limited participants start ([`Self::targets`]).
    pub peer_select: u8,
    /// Whether clog releases and receiver drains go out unpaced.
    pub burst: bool,
}

impl Default for CongestionPlan {
    fn default() -> Self {
        Self::OFF
    }
}

impl CongestionPlan {
    /// The plan of [`CongestionMode::Off`]: no limit and no burst.
    pub const OFF: Self = Self {
        mode: CongestionMode::Off,
        scope: Scope::SingleHonest,
        direction: Direction::Both,
        bandwidth: 0,
        backlog: None,
        peer_select: 0,
        burst: false,
    };

    /// The plan of [`CongestionMode::BurstOnly`]: no limit, with bursts.
    pub const BURST_ONLY: Self = Self {
        burst: true,
        mode: CongestionMode::BurstOnly,
        ..Self::OFF
    };

    /// Whether the plan is the default one: no limit and no burst.
    pub fn is_mild(&self) -> bool {
        *self == Self::OFF
    }

    /// Whether the plan puts limits on the network.
    pub const fn has_bandwidth_fault(&self) -> bool {
        matches!(
            self.mode,
            CongestionMode::Temporary | CongestionMode::Persistent
        )
    }

    /// Whether the limits end at GST.
    pub const fn is_temporary(&self) -> bool {
        matches!(self.mode, CongestionMode::Temporary)
    }

    /// Whether the limits hold for the whole run.
    pub const fn is_persistent(&self) -> bool {
        matches!(self.mode, CongestionMode::Persistent)
    }

    /// Whether the run may promise progress: every plan but a persistent one.
    pub const fn is_liveness_safe(&self) -> bool {
        !self.is_persistent()
    }

    /// The plan with persistent limits made temporary; every other plan
    /// unchanged.
    pub const fn liveness_safe(self) -> Self {
        match self.mode {
            CongestionMode::Persistent => Self {
                mode: CongestionMode::Temporary,
                ..self
            },
            _ => self,
        }
    }

    /// Whether clog releases and receiver drains of the run go out unpaced.
    pub const fn unclog_burst(&self) -> bool {
        self.burst
    }

    /// The `(egress, ingress)` bandwidth limit of a limited participant.
    pub fn limits(&self) -> (Option<usize>, Option<usize>) {
        let rate = self.bandwidth;
        match self.direction {
            Direction::Both => (Some(rate), Some(rate)),
            Direction::IngressOnly => (None, Some(rate)),
            Direction::EgressOnly => (Some(rate), None),
            Direction::Asymmetric if rate == 0 => (Some(0), Some(0)),
            Direction::Asymmetric => (Some(rate), Some((rate / 4).max(MIN_ASYMMETRIC_INGRESS))),
        }
    }

    /// The indices of the participants that get the bandwidth limit, in a
    /// committee of `n` whose first `faults` are Byzantine; empty for a plan
    /// without limits. The first one is honest participant
    /// `faults + peer_select % correct`. [`Scope::SingleHonest`] limits it,
    /// [`Scope::PairHonest`] it and the next honest one (wrapping among the
    /// honest), [`Scope::Majority`] a quorum of participants from it on
    /// (wrapping among all), and [`Scope::All`] every participant.
    pub fn targets(&self, n: usize, faults: usize) -> Vec<usize> {
        if !self.has_bandwidth_fault() || n == 0 {
            return Vec::new();
        }
        let correct = n.saturating_sub(faults);
        if correct == 0 {
            return match self.scope {
                Scope::All => (0..n).collect(),
                _ => Vec::new(),
            };
        }
        let first = usize::from(self.peer_select) % correct;
        let honest = |offset: usize| faults + (first + offset) % correct;
        match self.scope {
            Scope::SingleHonest => vec![honest(0)],
            Scope::PairHonest => (0..correct.min(2)).map(honest).collect(),
            Scope::Majority => {
                let quorum = bounds::quorum(u32::try_from(n).expect("committee size fits in u32"));
                (0..quorum as usize)
                    .map(|offset| (faults + first + offset) % n)
                    .collect()
            }
            Scope::All => (0..n).collect(),
        }
    }
}

/// The congestion vector: `congestion=default`, `congestion=burst_only`, or
/// the mode and the limits, as
/// `congestion=temp[scope=single(0),dir=both,bps=512,backlog=4,burst]` or
/// `congestion=persistent[scope=all,dir=ingress,bps=0,backlog=none]`. The
/// number of a scope is the plan's start selector. It holds no space.
impl fmt::Display for CongestionPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match self.mode {
            CongestionMode::Off => return f.write_str("congestion=default"),
            CongestionMode::BurstOnly => return f.write_str("congestion=burst_only"),
            CongestionMode::Temporary => "temp",
            CongestionMode::Persistent => "persistent",
        };
        let select = self.peer_select;
        write!(f, "congestion={mode}[scope=")?;
        match self.scope {
            Scope::SingleHonest => write!(f, "single({select})")?,
            Scope::PairHonest => write!(f, "pair({select})")?,
            Scope::Majority => write!(f, "majority({select})")?,
            Scope::All => f.write_str("all")?,
        }
        let direction = match self.direction {
            Direction::Both => "both",
            Direction::IngressOnly => "ingress",
            Direction::EgressOnly => "egress",
            Direction::Asymmetric => "asymmetric",
        };
        write!(f, ",dir={direction},bps={},backlog=", self.bandwidth)?;
        match self.backlog {
            Some(backlog) => write!(f, "{backlog}")?,
            None => f.write_str("none")?,
        }
        if self.burst {
            f.write_str(",burst")?;
        }
        f.write_str("]")
    }
}

/// The congestion of a run (2 bytes), kept raw:
///
/// ```text
/// Byte 0: [ mode (3b: 0..2) | scope (2b: 3..4) | burst (1b: 5) | direction (2b: 6..7) ]
/// Byte 1: [ bandwidth (3b: 0..2) | backlog (3b: 3..5) | peer select (2b: 6..7) ]
/// ```
///
/// The mode selector picks [`CongestionMode`]: `0..=3` off, `4` burst only,
/// `5..=6` temporary, `7` persistent. The scope selector picks [`Scope`] in
/// declaration order, the direction selector [`Direction`]; the bandwidth and
/// backlog selectors index [`BANDWIDTHS`] and [`BACKLOGS`]. A burst-only plan
/// always bursts; a temporary or persistent one bursts when its burst bit is
/// set. Off and burst-only plans ignore every other field. The all-zero bytes
/// are off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CongestionExt {
    /// The two wire bytes.
    pub raw: [u8; 2],
}

impl CongestionExt {
    /// The mode the bytes select.
    pub const fn mode(&self) -> CongestionMode {
        match self.raw[0] & 0x07 {
            0..=3 => CongestionMode::Off,
            4 => CongestionMode::BurstOnly,
            5 | 6 => CongestionMode::Temporary,
            _ => CongestionMode::Persistent,
        }
    }

    /// The plan the bytes select.
    pub const fn resolve(&self) -> CongestionPlan {
        let mode = self.mode();
        match mode {
            CongestionMode::Off => return CongestionPlan::OFF,
            CongestionMode::BurstOnly => return CongestionPlan::BURST_ONLY,
            CongestionMode::Temporary | CongestionMode::Persistent => {}
        }
        let (first, second) = (self.raw[0], self.raw[1]);
        let scope = match (first >> 3) & 0x03 {
            0 => Scope::SingleHonest,
            1 => Scope::PairHonest,
            2 => Scope::Majority,
            _ => Scope::All,
        };
        let direction = match first >> 6 {
            0 => Direction::Both,
            1 => Direction::IngressOnly,
            2 => Direction::EgressOnly,
            _ => Direction::Asymmetric,
        };
        CongestionPlan {
            mode,
            scope,
            direction,
            bandwidth: BANDWIDTHS[(second & 0x07) as usize],
            backlog: BACKLOGS[((second >> 3) & 0x07) as usize],
            peer_select: second >> 6,
            burst: (first >> 5) & 0x01 == 1,
        }
    }
}

impl ConfigExtension for CongestionExt {
    const LEN: usize = 2;
    const FALLBACK_TAG: u8 = CONGESTION_TAG;

    fn mild_default() -> Self {
        Self::default()
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            raw: bytes[..Self::LEN].try_into().expect("two congestion bytes"),
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[..Self::LEN].copy_from_slice(&self.raw);
    }

    fn fill(&self, draft: &mut Draft) {
        draft.congestion = self.resolve();
    }
}

/// Puts the limits of `plan` on the network of `participants`, a committee of
/// `configuration`: the bandwidth limit on each of its targets
/// ([`CongestionPlan::targets`]) and, when the plan has one, the backlog limit
/// on every participant. A plan without limits does nothing.
///
/// # Panics
///
/// Panics if the network has stopped.
pub async fn apply<P: Array>(
    oracle: &Oracle<P, deterministic::Context>,
    participants: &[P],
    plan: &CongestionPlan,
    configuration: Configuration,
) {
    if !plan.has_bandwidth_fault() {
        return;
    }
    let (egress, ingress) = plan.limits();
    for target in plan.targets(participants.len(), configuration.faults as usize) {
        oracle
            .limit_bandwidth(participants[target].clone(), egress, ingress)
            .await
            .expect("congestion: the network takes a bandwidth limit");
    }
    if let Some(backlog) = plan.backlog {
        for participant in participants {
            oracle
                .limit_backlog(participant.clone(), Some(backlog))
                .await
                .expect("congestion: the network takes a backlog limit");
        }
    }
}

/// Lifts every bandwidth and backlog limit of the network of `participants`,
/// so every message a limit held arrives within its link's latency, and
/// records in an armed fault budget that no participant is
/// [`Fault::Congested`] any longer.
///
/// # Panics
///
/// Panics if the network has stopped.
pub async fn clear<P: Array>(oracle: &Oracle<P, deterministic::Context>, participants: &[P]) {
    for participant in participants {
        oracle
            .limit_bandwidth(participant.clone(), None, None)
            .await
            .expect("congestion: the network lifts a bandwidth limit");
        oracle
            .limit_backlog(participant.clone(), None)
            .await
            .expect("congestion: the network lifts a backlog limit");
    }
    for node in 0..participants.len() {
        fault_budget::healed(node, Fault::Congested);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{N4F0C4, N4F1C3, N7F2C5, N7F5C2};
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_p2p::{
        Manager as _, Provider as _, Receiver as _, Recipients, Sender as _,
        simulated::{Config, Link, Network},
    };
    use commonware_runtime::{Clock as _, Quota, Runner as _, Spawner as _, Supervisor as _};
    use commonware_utils::{NZU32, NZUsize, ordered::Set, probability};
    use std::{
        collections::BTreeSet,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    fn ext(first: u8, second: u8) -> CongestionExt {
        CongestionExt::decode(&[first, second])
    }

    /// The byte 0 of a plan of `mode`, `scope`, `burst` and `direction`
    /// selectors.
    const fn first(mode: u8, scope: u8, burst: bool, direction: u8) -> u8 {
        mode | scope << 3 | (burst as u8) << 5 | direction << 6
    }

    /// The byte 1 of a plan of `bandwidth`, `backlog` and `select` selectors.
    const fn second(bandwidth: u8, backlog: u8, select: u8) -> u8 {
        bandwidth | backlog << 3 | select << 6
    }

    #[test]
    fn the_empty_and_the_zero_bytes_are_off() {
        assert_eq!(
            CongestionExt::decode(&[0; 2]),
            CongestionExt::mild_default()
        );
        let plan = CongestionExt::mild_default().resolve();
        assert_eq!(plan, CongestionPlan::OFF);
        assert_eq!(CongestionPlan::default(), CongestionPlan::OFF);
        assert!(plan.is_mild() && plan.is_liveness_safe());
        assert!(!plan.has_bandwidth_fault() && !plan.unclog_burst());
        assert!(plan.targets(4, 1).is_empty());
        for mode in 0..=3 {
            let plan = ext(first(mode, 3, true, 3), 0xff).resolve();
            assert_eq!(plan, CongestionPlan::default(), "{mode}");
        }
    }

    #[test]
    fn every_byte_string_round_trips() {
        for a in 0..=u8::MAX {
            for b in 0..=u8::MAX {
                let ext = ext(a, b);
                let mut out = [0; 2];
                ext.encode(&mut out);
                assert_eq!(out, [a, b]);
                assert_eq!(CongestionExt::decode(&out), ext);
            }
        }
    }

    #[test]
    fn the_mode_selector_splits_as_specified() {
        let modes: Vec<_> = (0..8).map(|mode| ext(mode, 0).mode()).collect();
        assert_eq!(
            modes,
            [
                CongestionMode::Off,
                CongestionMode::Off,
                CongestionMode::Off,
                CongestionMode::Off,
                CongestionMode::BurstOnly,
                CongestionMode::Temporary,
                CongestionMode::Temporary,
                CongestionMode::Persistent,
            ]
        );
    }

    /// Every field of a limiting plan comes from its selector, a burst-only
    /// plan always bursts and ignores the rest, and only a persistent plan is
    /// not liveness-safe.
    #[test]
    fn every_selector_picks_its_field() {
        let burst_only = ext(first(4, 3, false, 3), 0xff).resolve();
        assert_eq!(burst_only, CongestionPlan::BURST_ONLY);
        assert!(burst_only.unclog_burst() && burst_only.is_liveness_safe());
        assert!(!burst_only.is_mild() && !burst_only.has_bandwidth_fault());

        let scopes = [
            Scope::SingleHonest,
            Scope::PairHonest,
            Scope::Majority,
            Scope::All,
        ];
        let directions = [
            Direction::Both,
            Direction::IngressOnly,
            Direction::EgressOnly,
            Direction::Asymmetric,
        ];
        for (mode, expected) in [
            (5, CongestionMode::Temporary),
            (6, CongestionMode::Temporary),
            (7, CongestionMode::Persistent),
        ] {
            for scope in 0..4u8 {
                for direction in 0..4u8 {
                    for burst in [false, true] {
                        for bandwidth in 0..8u8 {
                            for backlog in 0..8u8 {
                                for select in 0..4u8 {
                                    let plan = ext(
                                        first(mode, scope, burst, direction),
                                        second(bandwidth, backlog, select),
                                    )
                                    .resolve();
                                    assert_eq!(plan.mode, expected);
                                    assert_eq!(plan.scope, scopes[usize::from(scope)]);
                                    assert_eq!(plan.direction, directions[usize::from(direction)]);
                                    assert_eq!(plan.burst, burst);
                                    assert_eq!(plan.bandwidth, BANDWIDTHS[usize::from(bandwidth)]);
                                    assert_eq!(plan.backlog, BACKLOGS[usize::from(backlog)]);
                                    assert_eq!(plan.peer_select, select);
                                    assert!(plan.has_bandwidth_fault() && !plan.is_mild());
                                    assert_eq!(plan.is_temporary(), mode != 7);
                                    assert_eq!(plan.is_liveness_safe(), mode != 7);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn each_direction_gives_its_limits() {
        let plan = |direction, bandwidth| CongestionPlan {
            mode: CongestionMode::Temporary,
            direction,
            bandwidth,
            ..CongestionPlan::OFF
        };
        assert_eq!(plan(Direction::Both, 512).limits(), (Some(512), Some(512)));
        assert_eq!(
            plan(Direction::IngressOnly, 512).limits(),
            (None, Some(512))
        );
        assert_eq!(plan(Direction::EgressOnly, 512).limits(), (Some(512), None));
        assert_eq!(
            plan(Direction::Asymmetric, 8_000).limits(),
            (Some(8_000), Some(2_000))
        );
        assert_eq!(
            plan(Direction::Asymmetric, 64).limits(),
            (Some(64), Some(64))
        );
        assert_eq!(plan(Direction::Asymmetric, 0).limits(), (Some(0), Some(0)));
    }

    /// The targets of every limiting plan in each committee of four and seven:
    /// distinct participants, honest ones for the single and pair scopes, a
    /// quorum for the majority scope and everyone for the all scope; the four
    /// selectors give the single scope four distinct honest targets, or every
    /// honest participant when there are fewer.
    #[test]
    fn the_targets_follow_the_scope() {
        for configuration in [N4F0C4, N4F1C3, N7F2C5, N7F5C2] {
            let n = configuration.n as usize;
            let faults = configuration.faults as usize;
            let correct = configuration.correct as usize;
            let quorum = bounds::quorum(configuration.n) as usize;
            let mut singles = BTreeSet::new();
            for scope in 0..4u8 {
                for select in 0..4u8 {
                    let plan = ext(first(5, scope, false, 0), second(0, 0, select)).resolve();
                    let targets = plan.targets(n, faults);
                    let distinct: BTreeSet<usize> = targets.iter().copied().collect();
                    assert_eq!(distinct.len(), targets.len(), "{plan}");
                    assert!(targets.iter().all(|target| *target < n), "{plan}");
                    let honest = targets.iter().all(|target| *target >= faults);
                    match plan.scope {
                        Scope::SingleHonest => {
                            assert!(honest && targets.len() == 1, "{plan}");
                            assert_eq!(targets[0], faults + usize::from(select) % correct);
                            singles.insert(targets[0]);
                        }
                        Scope::PairHonest => {
                            assert!(honest && targets.len() == correct.min(2), "{plan}");
                        }
                        Scope::Majority => {
                            assert_eq!(targets.len(), quorum, "{plan}");
                            assert_eq!(targets[0], faults + usize::from(select) % correct);
                        }
                        Scope::All => assert_eq!(targets, (0..n).collect::<Vec<_>>()),
                    }
                }
            }
            let reachable = correct.min(4);
            assert_eq!(singles.len(), reachable, "{configuration:?}");
        }
        let off = CongestionPlan::default();
        assert!(off.targets(4, 0).is_empty());
        assert!(CongestionPlan::BURST_ONLY.targets(4, 0).is_empty());
    }

    #[test]
    fn the_congestion_vector_names_the_mode_and_the_limits() {
        assert_eq!(CongestionPlan::default().to_string(), "congestion=default");
        assert_eq!(
            CongestionPlan::BURST_ONLY.to_string(),
            "congestion=burst_only"
        );
        let temporary = ext(first(5, 0, true, 0), second(4, 3, 0)).resolve();
        assert_eq!(
            temporary.to_string(),
            "congestion=temp[scope=single(0),dir=both,bps=512,backlog=4,burst]"
        );
        let persistent = ext(first(7, 3, false, 1), second(7, 7, 2)).resolve();
        assert_eq!(
            persistent.to_string(),
            "congestion=persistent[scope=all,dir=ingress,bps=0,backlog=none]"
        );
        for a in 0..=u8::MAX {
            for b in [0, 0x5a, 0xa5, 0xff] {
                let plan = ext(a, b).resolve();
                assert!(!plan.to_string().contains(' '), "{plan}");
            }
        }
    }

    /// The messages nodes 1 and 2 of a committee of four with no fault
    /// receive when node 0 sends each of them `count` messages under the
    /// limits of `plan`: a second after the sends, and a second after
    /// [`clear`].
    fn exchange(plan: CongestionPlan, count: usize) -> ([usize; 2], [usize; 2]) {
        const LINK: Link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: probability!(1.0),
        };
        deterministic::Runner::seeded(0).start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(4),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();
            let keys: Vec<ed25519::PublicKey> = (0..4u64)
                .map(|seed| ed25519::PrivateKey::from_seed(seed).public_key())
                .collect();
            let delivered: Vec<Arc<AtomicUsize>> = (0..4).map(|_| Arc::default()).collect();
            let mut senders = Vec::new();
            for (key, counter) in keys.iter().zip(&delivered) {
                let (sender, mut receiver) = oracle
                    .control(key.clone())
                    .register(0, Quota::per_second(NZU32!(u32::MAX)))
                    .await
                    .unwrap();
                senders.push(sender);
                let counter = counter.clone();
                context.child("receiver").spawn(move |_| async move {
                    while receiver.recv().await.is_ok() {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
            let mut manager = oracle.manager();
            manager.track(0, Set::from_iter_dedup(keys.iter().cloned()));
            assert!(manager.peer_set(0).await.is_some());
            for from in &keys {
                for to in keys.iter().filter(|to| *to != from) {
                    oracle
                        .add_link(from.clone(), to.clone(), LINK)
                        .await
                        .unwrap();
                }
            }
            apply(&oracle, &keys, &plan, N4F0C4).await;
            for _ in 0..count {
                for to in [1, 2] {
                    senders[0].send(Recipients::One(keys[to].clone()), vec![0u8; 64], false);
                }
            }
            let read = || [1, 2].map(|node| delivered[node].load(Ordering::Relaxed));
            context.sleep(Duration::from_secs(1)).await;
            let limited = read();
            clear(&oracle, &keys).await;
            context.sleep(Duration::from_secs(1)).await;
            (limited, read())
        })
    }

    /// A zero ingress limit on node 1 holds every message to it and none to
    /// node 2, and the clear delivers them all; a plan without limits holds
    /// nothing.
    #[test]
    fn a_limit_holds_until_the_clear_delivers() {
        // Scope single with selector 1: honest node 1.
        let plan = ext(first(5, 0, false, 1), second(7, 0, 1)).resolve();
        assert_eq!(plan.targets(4, 0), [1]);
        assert_eq!(plan.limits(), (None, Some(0)));
        assert_eq!(exchange(plan, 8), ([0, 8], [8, 8]));
        assert_eq!(exchange(CongestionPlan::OFF, 8), ([8, 8], [8, 8]));
    }

    /// A backlog limit of one drops what a sender queues behind a busy link
    /// past it: of the messages a zero limit holds, the clear delivers some
    /// but not all.
    #[test]
    fn a_backlog_limit_drops_what_waits_past_it() {
        let plan = ext(first(5, 0, false, 1), second(7, 1, 1)).resolve();
        assert_eq!(plan.backlog, NonZeroUsize::new(1));
        let (limited, cleared) = exchange(plan, 8);
        assert_eq!(limited, [0, 8]);
        assert!((1..8).contains(&cleared[0]), "{cleared:?}");
        assert_eq!(cleared[1], 8);
    }
}
