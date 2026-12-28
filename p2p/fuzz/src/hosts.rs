//! The `lookup` and `discovery` networks with one simulated machine per peer, under a fault
//! plan.
//!
//! Each peer runs on its own host of [deterministic::Runner::orchestrate], with its own IP
//! address, sockets and tasks, so the per-IP handshake quota applies per peer, as between real
//! machines. The input is the crate's [BaseInput] (the same operations, seed and peer count) plus
//! a [FaultPlan] drawn from the input tail. `RotateKeys` runs as in those targets, at every
//! running peer that does not lag. The plan crashes and restarts machines (on the same
//! or a new port), partitions and heals pairs, takes machines offline, fails or blackholes one
//! direction of a link, and caps bandwidth. After the last operation, one heal lifts every fault
//! and restarts every machine that is down. Then the peers register peer sets in rounds that give
//! every judged pair one dialer ([HostScheme::split]): in `lookup` one round in which each peer
//! dials the peers numbered below it and accepts the peers numbered above it; in `discovery`
//! round `r` makes peer `r` the only peer that is dialed, so the peers numbered above it dial it
//! at the address they learn from the bootstrapper.
//!
//! Two oracles judge the run:
//!
//! - `INTEGRITY`: every message a peer receives was accepted for it by its sender, in order per
//!   pair; messages before it may have been lost. From the first `RotateKeys` that a running
//!   peer learns on, a replacement link delivers beside the old one, so each accepted message
//!   arrives at most once, in any order. Expectations are kept when a machine crashes: a message already in a survivor's
//!   mailbox stays there, and a crash discards the bytes in flight on the crashed machine's
//!   connections at both ends.
//! - `RECONNECT`: in each round, every pair judged in it delivers a fresh message in each
//!   direction within a bound derived from the peers' configuration
//!   ([HostScheme::reconnect_bound]). Every pair is judged, except a pair in which one peer
//!   blocked the other and, in `discovery`, a pair with a peer that blocked or was blocked by the
//!   bootstrapper.

use crate::{
    Discovery, FuzzInput as BaseInput, KEYS, Lookup, MAX_INDEX, MAX_MSG_SIZE,
    MAX_SLEEP_DURATION_MS, NetworkOperation, NetworkScheme, PeerCtx, PeerId, PeerInfo, PeerNetwork,
    SEQUENCE_SIZE, SETTLE, TRACKED_PEER_SETS, Topology, handshake, keyed_entry, selected,
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::codec::FixedSize;
use commonware_cryptography::{Signer, ed25519};
use commonware_p2p::{
    Address, AddressableManager as _, Blocker, Channel, Manager as _, Receiver, Recipients, Sender,
    TrackedPeers,
    authenticated::{discovery, lookup},
};
use commonware_runtime::{
    Clock, IoBuf, Supervisor as _,
    deterministic::{
        self, Context, Host, World,
        network::{Behavior, Link, Oracle},
    },
};
use commonware_stream::Entry as _;
use commonware_utils::{
    FuzzRng, NZUsize, TryCollect,
    ordered::{Map, Set},
};
use futures::future::{BoxFuture, select_all};
use rand::{RngExt as _, seq::SliceRandom};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime},
};

/// Bytes at the end of the input that the plan is drawn from.
const PLAN_TAIL_BYTES: usize = 16;

/// XORed into the plan bytes, so the plan stream differs from other uses of the same bytes.
const PLAN_TAG: u8 = 0xb7;

/// Most fault events in one plan.
pub(crate) const MAX_FAULTS: usize = 6;

/// What the controller sleeps after applying a fault, chosen per event.
pub(crate) const FAULT_DELAYS: [Duration; 6] = [
    Duration::ZERO,
    Duration::from_millis(100),
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(20),
    Duration::from_secs(70),
];

/// Bandwidth caps in bytes per second, chosen per direction; `None` lifts the cap.
const BANDWIDTH_CAPS: [Option<usize>; 4] =
    [None, Some(2 * 1024), Some(16 * 1024), Some(128 * 1024)];

/// Port of every peer before it moves; a move adds one.
pub(crate) const BASE_PORT: u16 = 63000;

/// Index of the first fresh peer set: above every index that setup, or a `RegisterPeers` operation
/// before the first `RotateKeys`, uses. A tracker accepts only an index above every one it
/// registered, so rotations, later `RegisterPeers` operations and the rounds after the heal take
/// fresh indices, as in the `lookup` and `discovery` targets.
const FIRST_FRESH_INDEX: u64 = {
    let sets = 2 * TRACKED_PEER_SETS.get() as u64;
    let registered = MAX_INDEX as u64;
    if sets > registered { sets } else { registered }
};

/// Time between two rounds of probes during the reconnect check: short against the bound.
pub(crate) const PROBE_INTERVAL: Duration = Duration::from_secs(5);

/// Payload size of a probe.
const PROBE_BYTES: usize = 16;

/// Connection attempt cycles the reconnect bound allows: two attempts and one to spare
/// ([HostScheme::reconnect_bound]).
pub(crate) const RECONNECT_CYCLES: u32 = 3;

/// The direction of a link that a [Fault::OneWay] breaks, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OneWayKind {
    /// Cut streams and refuse dials in this direction.
    Fail,
    /// Hold dials and bytes in this direction until the link is restored.
    Blackhole,
}

/// One fault of a [FaultPlan]. Peer numbers are taken modulo the peer count; the two ends of
/// a pair always differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Crash the peer's machine. A down peer stays down until a restart or the heal.
    Crash { peer: u8 },
    /// Restart the peer's machine, crashing it first if it runs; with `new_port`, on the next
    /// port.
    Restart { peer: u8, new_port: bool },
    /// Cut both directions between two machines and refuse new connections.
    Partition { a: u8, b: u8 },
    /// Lift a partition between two machines and restore both directed links.
    Heal { a: u8, b: u8 },
    /// Take a machine offline: cut its connections and refuse its dials.
    Offline { peer: u8 },
    /// Bring a machine back online.
    Online { peer: u8 },
    /// Break one direction of a link.
    OneWay { from: u8, to: u8, kind: OneWayKind },
    /// Cap a machine's egress and ingress bandwidth.
    LimitBandwidth {
        peer: u8,
        egress: Option<usize>,
        ingress: Option<usize>,
    },
}

/// A fault, where it fires among the operations, and how long the run waits after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultEvent {
    /// Position among the operations, scaled to `0..=255` ([Self::position]).
    pub at: u8,
    /// The fault.
    pub fault: Fault,
    /// Time the controller sleeps after applying the fault.
    pub delay: Duration,
}

impl FaultEvent {
    /// The index of the operation this event fires before; `operations` means after the last.
    pub const fn position(&self, operations: usize) -> usize {
        self.at as usize * (operations + 1) / 256
    }

    fn draw(rng: &mut FuzzRng) -> Self {
        let at = rng.random();
        let fault = match rng.random_range(0..8u8) {
            0 => Fault::Crash { peer: rng.random() },
            1 => Fault::Restart {
                peer: rng.random(),
                new_port: rng.random(),
            },
            2 => Fault::Partition {
                a: rng.random(),
                b: rng.random(),
            },
            3 => Fault::Heal {
                a: rng.random(),
                b: rng.random(),
            },
            4 => Fault::Offline { peer: rng.random() },
            5 => Fault::Online { peer: rng.random() },
            6 => Fault::OneWay {
                from: rng.random(),
                to: rng.random(),
                kind: if rng.random() {
                    OneWayKind::Fail
                } else {
                    OneWayKind::Blackhole
                },
            },
            _ => Fault::LimitBandwidth {
                peer: rng.random(),
                egress: BANDWIDTH_CAPS[rng.random_range(0..BANDWIDTH_CAPS.len())],
                ingress: BANDWIDTH_CAPS[rng.random_range(0..BANDWIDTH_CAPS.len())],
            },
        };
        let delay = FAULT_DELAYS[rng.random_range(0..FAULT_DELAYS.len())];
        Self { at, fault, delay }
    }
}

/// The faults of a run, in firing order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FaultPlan {
    /// The events, ordered by position; events at one position keep their drawn order.
    pub events: Vec<FaultEvent>,
}

impl FaultPlan {
    /// The plan of the fuzzer's input `data`: a stream over its last `PLAN_TAIL_BYTES` bytes,
    /// each XOR `PLAN_TAG`. The empty input has the empty plan; any other input draws
    /// `0..=MAX_FAULTS` events. Pure: the same bytes give the same plan.
    pub fn draw(data: &[u8]) -> Self {
        if data.is_empty() {
            return Self::default();
        }
        let tail = &data[data.len().saturating_sub(PLAN_TAIL_BYTES)..];
        let mut rng = FuzzRng::new(tail.iter().map(|byte| byte ^ PLAN_TAG).collect());
        let count = rng.random_range(0..=MAX_FAULTS);
        let mut events: Vec<_> = (0..count).map(|_| FaultEvent::draw(&mut rng)).collect();
        events.sort_by_key(|event| event.at);
        Self { events }
    }
}

/// Input of the host targets: the crate's input and the fault plan of its tail.
///
/// `base` decodes from all the bytes exactly as the `lookup` and `discovery` targets decode
/// their input, and `plan` is drawn from the same bytes ([FaultPlan::draw]).
#[derive(Debug)]
pub struct FuzzInput {
    /// Seed, operations and peer count, as in the `lookup` and `discovery` targets.
    pub base: BaseInput,
    /// The faults of the run.
    pub plan: FaultPlan,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let plan = FaultPlan::draw(u.peek_bytes(u.len()).unwrap_or_default());
        Ok(Self {
            base: BaseInput::arbitrary(u)?,
            plan,
        })
    }

    fn arbitrary_take_rest(u: Unstructured<'a>) -> arbitrary::Result<Self> {
        let plan = FaultPlan::draw(u.peek_bytes(u.len()).unwrap_or_default());
        Ok(Self {
            base: BaseInput::arbitrary_take_rest(u)?,
            plan,
        })
    }
}

/// A network scheme as the host targets run it.
pub trait HostScheme: NetworkScheme {
    /// Whether peers learn addresses through peer 0, the bootstrapper.
    const BOOTSTRAPPED: bool;

    /// Peer sets each peer tracks, so a round registers this many to evict every older set.
    const TRACKED_SETS: u64;

    /// Whether a restart may move `peer` to a new port.
    fn may_move(peer: PeerId) -> bool;

    /// Time after the start of a round within which every pair judged in it reconnects, among
    /// `peers` peers.
    ///
    /// In a round each judged pair has one dialer: the other end tracks the dialer only as a
    /// secondary peer, which it accepts but never dials, and has not dialed it since the heal.
    /// The dialer's first attempt may be refused: the other end may still be cooling down from a
    /// reservation made before the heal, or still running a dial it started then. From then on
    /// the other end reserves the pair only when it accepts the dialer's attempts, so the next
    /// attempt, at least one cooldown later, finds it free. Each attempt starts within one cycle
    /// of the last (cooldown, jitter of up to half the cooldown, dial and handshake timeouts), and
    /// the dialer reaches every peer within one dial period per peer. The bound allows
    /// `RECONNECT_CYCLES` (3) cycles, plus what a scheme needs to learn an address.
    fn reconnect_bound(peers: usize) -> Duration;

    /// Rounds after the heal among `peers` peers.
    fn rounds(peers: usize) -> usize;

    /// The round in which the pair of `a` and `b` is judged.
    fn round_of(a: PeerId, b: PeerId) -> usize;

    /// The peers that peer `id` of `peers` tracks as primary (dialed) and as secondary (only
    /// accepted) in the sets registered for `round`. Every pair judged in the round gets one
    /// dialer.
    fn split(round: usize, id: PeerId, peers: usize) -> (Vec<PeerId>, Vec<PeerId>);

    /// Registers the peer set `index` with the given primary peers, which are dialed, and
    /// secondary peers, which are only accepted.
    fn register_split<'a>(
        oracle: &'a mut Self::Oracle,
        index: u64,
        topo: &'a Topology,
        primary: &'a [PeerId],
        secondary: &'a [PeerId],
    ) -> impl Future<Output = ()>;
}

/// One connection attempt: the cooldown, the dial jitter of up to half of it, the dial timeout
/// and the handshake timeout.
pub(crate) fn cycle(
    cooldown: Duration,
    dial_timeout: Duration,
    handshake_timeout: Duration,
) -> Duration {
    cooldown + cooldown / 2 + dial_timeout + handshake_timeout
}

/// A configuration value of the size the bound is computed for.
fn bound_key() -> ed25519::PrivateKey {
    ed25519::PrivateKey::from_seed(0)
}

fn bound_address() -> SocketAddr {
    address_after(host_ip(0), 0)
}

/// Address of a peer on the host at `ip` after `moves` restarts on a new port.
pub(crate) fn address_after(ip: IpAddr, moves: u16) -> SocketAddr {
    SocketAddr::new(ip, BASE_PORT + moves)
}

/// The names of `ids` in `topo`, with each one's address.
fn addressed(topo: &Topology, ids: &[PeerId]) -> Map<ed25519::PublicKey, Address> {
    ids.iter()
        .map(|&id| {
            let peer = &topo.peers[id as usize];
            (peer.public_key.clone(), peer.address.into())
        })
        .try_collect()
        .expect("public keys are unique")
}

/// The names of `ids` in `topo`.
fn named(topo: &Topology, ids: &[PeerId]) -> Set<ed25519::PublicKey> {
    ids.iter()
        .map(|&id| topo.peers[id as usize].public_key.clone())
        .try_collect()
        .expect("public keys are unique")
}

impl HostScheme for Lookup {
    const BOOTSTRAPPED: bool = false;
    // `Lookup::create_network` tracks twice the topology's sets.
    const TRACKED_SETS: u64 = 2 * TRACKED_PEER_SETS.get() as u64;

    fn may_move(_: PeerId) -> bool {
        true
    }

    // One round judges every pair.
    fn rounds(_: usize) -> usize {
        1
    }

    fn round_of(_: PeerId, _: PeerId) -> usize {
        0
    }

    // Each peer dials itself and the peers numbered below it, and accepts those above it.
    // `lookup` sets are local to each peer, so the peers may track different sets.
    fn split(_: usize, id: PeerId, peers: usize) -> (Vec<PeerId>, Vec<PeerId>) {
        split_at(id, peers)
    }

    fn reconnect_bound(peers: usize) -> Duration {
        // The configuration `Lookup::create_network` starts from; it overrides no timing.
        let config = lookup::Config::recommended(
            handshake(&bound_key(), KEYS),
            b"fuzz_namespace",
            bound_address(),
            NZUsize!(peers),
            MAX_MSG_SIZE,
            NZUsize!(1_000),
        );
        cycle(
            config.peer_connection_cooldown,
            config.dial_timeout.get(),
            config.handshake_timeout.get(),
        ) * RECONNECT_CYCLES
            + config.dial_frequency.get() * peers as u32
    }

    async fn register_split<'a>(
        oracle: &'a mut Self::Oracle,
        index: u64,
        topo: &'a Topology,
        primary: &'a [PeerId],
        secondary: &'a [PeerId],
    ) {
        let peers = TrackedPeers::new(addressed(topo, primary), addressed(topo, secondary));
        oracle.track(index, keyed_entry(&topo.peers[0].signer).peers(peers));
    }
}

impl HostScheme for Discovery {
    const BOOTSTRAPPED: bool = true;
    // `Discovery::create_network` tracks the topology's sets.
    const TRACKED_SETS: u64 = TRACKED_PEER_SETS.get() as u64;

    fn may_move(peer: PeerId) -> bool {
        // Every other peer holds the bootstrapper's address in its configuration.
        peer != 0
    }

    // Round `r` judges the pairs of peer `r` with the peers numbered above it. The last peer
    // has no such pair.
    fn rounds(peers: usize) -> usize {
        peers - 1
    }

    fn round_of(a: PeerId, b: PeerId) -> usize {
        a.min(b) as usize
    }

    // Every peer tracks the same set, as gossip requires: peer `round` as the only primary peer,
    // so every other peer dials it and it dials only the bootstrapper, which every peer dials as
    // a persistent peer. The pairs of the bootstrapper connect in round 0 and stay connected, so
    // in a later round the bootstrapper's dials and the dials to it change nothing.
    fn split(round: usize, _: PeerId, peers: usize) -> (Vec<PeerId>, Vec<PeerId>) {
        let all = (0..peers).map(|peer| peer as PeerId);
        (
            all.clone().filter(|&peer| peer as usize == round).collect(),
            all.filter(|&peer| peer as usize != round).collect(),
        )
    }

    fn reconnect_bound(peers: usize) -> Duration {
        // The configuration `Discovery::create_network` starts from; it overrides no timing.
        let config = discovery::Config::recommended(
            handshake(&bound_key(), KEYS),
            b"fuzz_namespace",
            bound_address(),
            bound_address(),
            Vec::new(),
            NZUsize!(peers),
            MAX_MSG_SIZE,
            NZUsize!(100),
        );
        // In round `r > 0` a dialer may hold a moved peer's old address. Its attempts there fail,
        // and after `dial_fail_limit` failures it asks the peers it is connected to for the
        // address at its next bit-vector gossip. The bootstrapper answers, as it is connected to
        // both ends since round 0 and holds the newer record the peer greeted it with. The
        // dialer's next attempt after that goes to the new address. The bound allows the failed
        // attempts and two gossip periods on top of the cycles of every scheme.
        let attempts = RECONNECT_CYCLES + config.dial_fail_limit as u32;
        cycle(
            config.peer_connection_cooldown,
            config.dial_timeout.get(),
            config.handshake_timeout.get(),
        ) * attempts
            + config.gossip_bit_vec_frequency.get() * 2
            + config.dial_frequency.get() * peers as u32
    }

    async fn register_split<'a>(
        oracle: &'a mut Self::Oracle,
        index: u64,
        topo: &'a Topology,
        primary: &'a [PeerId],
        secondary: &'a [PeerId],
    ) {
        let peers = TrackedPeers::new(named(topo, primary), named(topo, secondary));
        let _ = oracle.track(index, keyed_entry(&topo.peers[0].signer).peers(peers));
    }
}

/// A message a peer accepted for a recipient that the recipient has not read yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    message: IoBuf,
    /// The sender's incarnation when it accepted the message.
    epoch: u32,
    /// Whether the message is a probe of the reconnect check.
    fresh: bool,
}

impl Expected {
    /// Whether the message is a probe of a reconnect or recovery check.
    pub(crate) const fn fresh(&self) -> bool {
        self.fresh
    }
}

/// Why a delivered message breaks the `INTEGRITY` oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// Nothing is expected from this sender at this receiver.
    NoQueue,
    /// The message is not among those expected from this sender at this receiver.
    NotQueued,
}

/// The `INTEGRITY` oracle: per pair, the accepted messages its receiver has not read yet.
#[derive(Debug, Default)]
pub struct Expectations {
    queues: HashMap<(PeerId, PeerId), VecDeque<Expected>>,
    /// Receivers with at least one queued message, ascending.
    pending: BTreeSet<PeerId>,
    /// Whether messages of a pair may arrive in any order ([Self::reorder]).
    any_order: bool,
}

impl Expectations {
    /// Queues a message that `from` accepted for `to`.
    pub fn expect(&mut self, to: PeerId, from: PeerId, message: IoBuf, epoch: u32, fresh: bool) {
        self.queues
            .entry((to, from))
            .or_default()
            .push_back(Expected {
                message,
                epoch,
                fresh,
            });
        self.pending.insert(to);
    }

    /// Lets the messages of every pair arrive in any order from now on, each at most once.
    pub const fn reorder(&mut self) {
        self.any_order = true;
    }

    /// Takes the queued entry that a message `to` received from `from` matches. In order, every
    /// entry before it goes too (those messages were lost); after [Self::reorder], only the entry.
    pub fn deliver(
        &mut self,
        to: PeerId,
        from: PeerId,
        message: &IoBuf,
    ) -> Result<Expected, Violation> {
        let queue = self.queues.get_mut(&(to, from)).ok_or(Violation::NoQueue)?;
        let position = queue
            .iter()
            .position(|entry| entry.message == *message)
            .ok_or(Violation::NotQueued)?;
        let entry = if self.any_order {
            queue.remove(position)
        } else {
            queue.drain(..=position).last()
        }
        .expect("position is in range");
        if queue.is_empty() {
            self.queues.remove(&(to, from));
            if !self.queues.keys().any(|&(receiver, _)| receiver == to) {
                self.pending.remove(&to);
            }
        }
        Ok(entry)
    }

    /// Receivers with at least one queued message, ascending.
    pub fn receivers(&self) -> Vec<PeerId> {
        self.pending.iter().copied().collect()
    }

    /// Drops every entry sent by or to `peer`.
    fn forget(&mut self, peer: PeerId) {
        self.queues
            .retain(|&(to, from), _| to != peer && from != peer);
        self.pending = self.queues.keys().map(|&(to, _)| to).collect();
    }
}

/// The ordered pairs that the `RECONNECT` oracle judges among `peers` peers, given every
/// `(blocker, blocked)` block made in the run: every pair less the pairs with a block between
/// their ends and, with `bootstrapped`, less the pairs with a peer that has a block with peer 0,
/// as such a peer cannot learn or share addresses through it.
pub fn judged_pairs(
    peers: usize,
    blocks: &BTreeSet<(PeerId, PeerId)>,
    bootstrapped: bool,
) -> BTreeSet<(PeerId, PeerId)> {
    // A peer's own record is not blockable, so a self-block changes nothing.
    let related =
        |x: PeerId, y: PeerId| x != y && (blocks.contains(&(x, y)) || blocks.contains(&(y, x)));
    let isolated = |x: PeerId| bootstrapped && related(x, 0);
    let ids = || (0..peers).map(|id| id as PeerId);
    ids()
        .flat_map(|a| ids().map(move |b| (a, b)))
        .filter(|&(a, b)| a != b && !related(a, b) && !isolated(a) && !isolated(b))
        .collect()
}

/// The peers that learn a key rotation: each running peer whose `lagging` bit is clear.
/// `running` holds one entry per peer, in order.
fn learners(running: impl IntoIterator<Item = bool>, lagging: u8) -> Vec<usize> {
    running
        .into_iter()
        .enumerate()
        .filter(|&(id, running)| running && lagging & (1 << id) == 0)
        .map(|(id, _)| id)
        .collect()
}

/// Splits `peers` into those numbered up to `last` and those above it.
fn split_at(last: PeerId, peers: usize) -> (Vec<PeerId>, Vec<PeerId>) {
    let all = (0..peers).map(|peer| peer as PeerId);
    (
        all.clone().filter(|&peer| peer <= last).collect(),
        all.filter(|&peer| peer > last).collect(),
    )
}

/// Maps two fault bytes to two different peers among `peers`.
pub const fn pair(a: u8, b: u8, peers: usize) -> (usize, usize) {
    let a = a as usize % peers;
    (a, (a + 1 + b as usize % (peers - 1)) % peers)
}

/// The address of peer `id`'s machine.
pub(crate) fn host_ip(id: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, id as u8 + 1, 1))
}

/// What a run did, for measurements and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// State of the runtime's audit log at the end.
    pub digest: String,
    /// Fault events applied.
    pub faults: usize,
    /// Machine crashes, including those of restarts.
    pub crashes: usize,
    /// Machine restarts, including those of the heal.
    pub restarts: usize,
    /// Restarts on a new port.
    pub moves: usize,
    /// `RotateKeys` operations run.
    pub rotations: usize,
    /// Messages read and matched.
    pub delivered: usize,
    /// Messages read after their sender crashed, accepted before the crash.
    pub delivered_after_sender_crash: usize,
    /// Ordered pairs the reconnect check judged.
    pub judged_pairs: usize,
    /// Time from the heal until the last judged pair delivered a probe.
    pub reconnect: Duration,
}

/// Harness-side faults that controls plant.
#[derive(Clone, Copy, Debug, Default)]
struct Plant {
    /// Drop every expectation with a peer when it crashes.
    forget_at_crash: bool,
    /// Leave changed links as they are at the heal.
    skip_link_restore: bool,
}

/// One machine and the peer network on it, while it runs.
struct Machine<N: NetworkScheme> {
    host: Host,
    /// Restarts that moved the peer to a new port.
    moves: u16,
    /// Crashes so far.
    epoch: u32,
    /// Time of the last crash.
    crashed_at: SystemTime,
    network: Option<PeerNetwork<N::Sender, N::Receiver, N::Oracle>>,
}

/// A message one peer's receiver returned, or its error, with the peer.
type Read<N> = (
    usize,
    Result<
        commonware_p2p::Message<ed25519::PublicKey>,
        <<N as NetworkScheme>::Receiver as Receiver>::Error,
    >,
);

/// The faults a heal must lift.
#[derive(Default)]
pub(crate) struct Faults {
    partitions: BTreeSet<(usize, usize)>,
    offline: BTreeSet<usize>,
    /// Directed links that exist apart from the default link.
    links: BTreeSet<(usize, usize)>,
    capped: BTreeSet<usize>,
}

impl Faults {
    /// Sets the directed link from the machine at `ips[from]` to the machine at `ips[to]`.
    fn set_link(&mut self, network: &Oracle, ips: &[IpAddr], from: usize, to: usize, link: Link) {
        let (src, dst) = (ips[from], ips[to]);
        if self.links.insert((from, to)) {
            network.add_link(src, dst, link).expect("the link is new");
        } else {
            network
                .update_link(src, dst, link)
                .expect("the link exists");
        }
    }

    /// Applies `fault` to the network of the machines at `ips`, one per peer. A crash or a
    /// restart changes no link, so the caller applies it.
    pub(crate) fn apply(&mut self, network: &Oracle, ips: &[IpAddr], fault: Fault) {
        let peers = ips.len();
        let one = |peer: u8| peer as usize % peers;
        match fault {
            Fault::Crash { .. } | Fault::Restart { .. } => {}
            Fault::Partition { a, b } => {
                let (a, b) = pair(a, b, peers);
                network.partition(ips[a], ips[b]);
                self.partitions.insert((a.min(b), a.max(b)));
            }
            Fault::Heal { a, b } => {
                let (a, b) = pair(a, b, peers);
                network.heal(ips[a], ips[b]);
                self.partitions.remove(&(a.min(b), a.max(b)));
                for (from, to) in [(a, b), (b, a)] {
                    if self.links.contains(&(from, to)) {
                        self.set_link(network, ips, from, to, Link::ZERO);
                    }
                }
            }
            Fault::Offline { peer } => {
                let id = one(peer);
                network.set_online(ips[id], false);
                self.offline.insert(id);
            }
            Fault::Online { peer } => {
                let id = one(peer);
                network.set_online(ips[id], true);
                self.offline.remove(&id);
            }
            Fault::OneWay { from, to, kind } => {
                let (from, to) = pair(from, to, peers);
                let behavior = match kind {
                    OneWayKind::Fail => Behavior::Fail,
                    OneWayKind::Blackhole => Behavior::Blackhole,
                };
                self.set_link(network, ips, from, to, Link::ZERO.with_behavior(behavior));
            }
            Fault::LimitBandwidth {
                peer,
                egress,
                ingress,
            } => {
                let id = one(peer);
                network.limit_bandwidth(ips[id], egress, ingress);
                if egress.is_some() || ingress.is_some() {
                    self.capped.insert(id);
                } else {
                    self.capped.remove(&id);
                }
            }
        }
    }

    /// Lifts every fault [Self::apply] made; with `restore_links` false, leaves changed links as
    /// they are.
    pub(crate) fn lift(&mut self, network: &Oracle, ips: &[IpAddr], restore_links: bool) {
        if restore_links {
            for (from, to) in self.links.clone() {
                self.set_link(network, ips, from, to, Link::ZERO);
            }
        }
        for (a, b) in std::mem::take(&mut self.partitions) {
            network.heal(ips[a], ips[b]);
        }
        for id in std::mem::take(&mut self.offline) {
            network.set_online(ips[id], true);
        }
        for id in std::mem::take(&mut self.capped) {
            network.limit_bandwidth(ips[id], None, None);
        }
    }
}

/// The peers of a run, their machines and the oracles' state.
struct Cluster<N: HostScheme> {
    world: World,
    network: Oracle,
    peers: Vec<PeerInfo>,
    pk_to_id: HashMap<ed25519::PublicKey, PeerId>,
    machines: Vec<Machine<N>>,
    expected: Expectations,
    blocks: BTreeSet<(PeerId, PeerId)>,
    faults: Faults,
    /// The next fresh index ([FIRST_FRESH_INDEX]).
    next_index: u64,
    /// Whether a `RotateKeys` operation ran.
    rotated: bool,
    /// Sequence number of the next payload ([Self::payload]).
    sequence: u32,
    /// Whether an operation sent an empty message.
    empty_sent: bool,
    report: Report,
    plant: Plant,
}

impl<N: HostScheme> Cluster<N> {
    async fn new(mut world: World, peers: u8, plant: Plant) -> Self {
        let network = world.network();
        let mut infos = Vec::new();
        let mut pk_to_id = HashMap::new();
        let mut machines = Vec::new();
        for id in 0..peers {
            let signer = ed25519::PrivateKey::from_seed(world.random());
            let public_key = signer.public_key();
            pk_to_id.insert(public_key.clone(), id);
            infos.push(PeerInfo {
                signer,
                public_key,
                address: address_after(host_ip(id as usize), 0),
            });
            machines.push(Machine {
                host: world.host(host_ip(id as usize)),
                moves: 0,
                epoch: 0,
                crashed_at: SystemTime::UNIX_EPOCH,
                network: None,
            });
        }
        let mut cluster = Self {
            world,
            network,
            peers: infos,
            pk_to_id,
            machines,
            expected: Expectations::default(),
            blocks: BTreeSet::new(),
            faults: Faults::default(),
            next_index: FIRST_FRESH_INDEX,
            rotated: false,
            sequence: 0,
            empty_sent: false,
            report: Report::default(),
            plant,
        };
        for id in 0..cluster.machines.len() {
            let context = cluster.machines[id].host.context();
            cluster.start(id, context).await;
        }
        cluster
    }

    /// The topology with every peer's current address.
    fn topology(&self) -> Arc<Topology> {
        Arc::new(Topology {
            peers: self.peers.clone(),
            base_port: BASE_PORT,
            tracked_peer_sets: TRACKED_PEER_SETS,
            pk_to_id: self.pk_to_id.clone(),
        })
    }

    async fn start(&mut self, id: usize, context: Context) {
        let topo = self.topology();
        let peer = PeerCtx {
            id: id as PeerId,
            info: topo.peers[id].clone(),
            topo: topo.clone(),
        };
        let context = context.child("peer").with_attribute("id", id);
        self.machines[id].network = Some(N::create_network(context, &peer).await);
    }

    fn crash(&mut self, id: usize) {
        if self.machines[id].network.is_none() {
            return;
        }
        self.machines[id].host.crash();
        self.machines[id].network = None;
        self.machines[id].epoch += 1;
        self.machines[id].crashed_at = self.world.current();
        self.report.crashes += 1;
        if self.plant.forget_at_crash {
            self.expected.forget(id as PeerId);
        }
    }

    async fn restart(&mut self, id: usize, move_port: bool) {
        self.crash(id);
        if move_port {
            // A discovery peer signs its address record with a millisecond timestamp, and a peer
            // keeps a record only if it is strictly newer than the one it holds. Restarting in the
            // millisecond of the crash could sign the new address with the old timestamp.
            let earliest = self.machines[id].crashed_at + Duration::from_millis(1);
            self.world.sleep_until(earliest).await;
        }
        let context = self.machines[id].host.restart();
        if move_port {
            let machine = &mut self.machines[id];
            machine.moves += 1;
            self.peers[id].address = address_after(machine.host.ip(), machine.moves);
            self.report.moves += 1;
        }
        self.report.restarts += 1;
        self.start(id, context).await;
    }

    /// A payload of `size` bytes: as many low bytes of the run's next sequence number as it holds,
    /// then random bytes. Operations send fewer than 256 messages, at most one of them empty,
    /// before any probe, so no two messages of a run are equal.
    fn payload(&mut self, size: usize) -> IoBuf {
        let mut bytes = vec![0u8; size];
        let prefix = size.min(SEQUENCE_SIZE);
        bytes[..prefix].copy_from_slice(&self.sequence.to_le_bytes()[..prefix]);
        self.sequence = self.sequence.wrapping_add(1);
        self.world.fill(&mut bytes[prefix..]);
        IoBuf::from(bytes)
    }

    /// Sends `message` from `from`; queues it for every accepted recipient. Returns how many
    /// recipients accepted it.
    fn submit(
        &mut self,
        from: usize,
        recipients: Recipients<ed25519::PublicKey>,
        message: IoBuf,
        fresh: bool,
    ) -> usize {
        let epoch = self.machines[from].epoch;
        let Some(network) = self.machines[from].network.as_mut() else {
            return 0;
        };
        // Low priority only, so each pair keeps the order of its messages.
        let accepted = network.sender.send(recipients, message.clone(), false);
        let mut count = 0;
        for pk in accepted {
            if let Some(&to) = self.pk_to_id.get(&pk) {
                self.expected
                    .expect(to, from as PeerId, message.clone(), epoch, fresh);
                count += 1;
            }
        }
        count
    }

    /// Checks a message `to` received with `INTEGRITY` and returns its entry.
    fn deliver(&mut self, to: PeerId, sender: ed25519::PublicKey, message: IoBuf) -> Expected {
        let Some(&from) = self.pk_to_id.get(&sender) else {
            panic!(
                "INTEGRITY violated: peer {to} received a message from unknown sender {sender:?}"
            );
        };
        match self.expected.deliver(to, from, &message) {
            Ok(entry) => {
                self.report.delivered += 1;
                if entry.epoch < self.machines[from as usize].epoch {
                    self.report.delivered_after_sender_crash += 1;
                }
                entry
            }
            Err(Violation::NoQueue) => {
                panic!(
                    "INTEGRITY violated: no expected messages from sender {from} to receiver {to}"
                )
            }
            Err(Violation::NotQueued) => panic!(
                "INTEGRITY violated: unexpected message from sender {from} to receiver {to}, len {}",
                message.len()
            ),
        }
    }

    /// Reads one message, waiting up to [MAX_SLEEP_DURATION_MS], at every running receiver
    /// with queued messages.
    async fn receive_round(&mut self) {
        for to in self.expected.receivers() {
            self.read(to).await;
        }
    }

    /// Reads one message at `to`, if it runs, waiting up to [MAX_SLEEP_DURATION_MS], and checks
    /// it with `INTEGRITY`.
    async fn read(&mut self, to: PeerId) {
        let Some(network) = self.machines[to as usize].network.as_mut() else {
            return;
        };
        let timeout = self
            .world
            .sleep(Duration::from_millis(MAX_SLEEP_DURATION_MS));
        let received = commonware_macros::select! {
            result = network.receiver.recv() => result.ok(),
            _ = timeout => None,
        };
        if let Some((sender, message)) = received {
            self.deliver(to, sender, message);
        }
    }

    async fn operate(&mut self, operation: NetworkOperation) {
        let peers = self.machines.len();
        match operation {
            NetworkOperation::SendMessage {
                from_idx,
                num_recipients,
                msg_size,
            } => {
                let from = from_idx as usize % peers;
                if self.machines[from].network.is_none() {
                    return;
                }
                let mut msg_size = msg_size.clamp(0, MAX_MSG_SIZE as usize - Channel::SIZE);
                if msg_size == 0 {
                    msg_size = usize::from(self.empty_sent);
                    self.empty_sent = true;
                }
                let message = self.payload(msg_size);

                let mut available: Vec<_> = (0..peers).filter(|&id| id != from).collect();
                available.shuffle(&mut self.world);
                let count = (num_recipients as usize).clamp(1, available.len());
                let selected = &available[..count];
                let recipients = if count == available.len() {
                    Recipients::All
                } else if count == 1 {
                    Recipients::One(self.peers[selected[0]].public_key.clone())
                } else {
                    Recipients::Some(
                        selected
                            .iter()
                            .map(|&id| self.peers[id].public_key.clone())
                            .collect(),
                    )
                };
                self.submit(from, recipients, message, false);
            }
            NetworkOperation::ReceiveMessages => self.receive_round().await,
            NetworkOperation::RegisterPeers {
                peer_idx,
                index,
                peer_set_size,
            } => {
                let id = peer_idx as usize % peers;
                if self.machines[id].network.is_none() {
                    return;
                }
                let index = if self.rotated {
                    let index = self.next_index + u64::from(index % MAX_INDEX);
                    self.next_index = index + 1;
                    index
                } else {
                    u64::from(index % MAX_INDEX)
                };
                let size = (peer_set_size as usize).clamp(1, peers);
                let mut members = BTreeSet::new();
                for _ in 0..size {
                    members.insert((self.world.random::<u64>() as usize % peers) as PeerId);
                }
                let members: Vec<_> = members.into_iter().collect();
                let topo = self.topology();
                let network = self.machines[id].network.as_mut().expect("peer runs");
                N::register_peers(&mut network.oracle, index, &topo, &members).await;
            }
            NetworkOperation::BlockPeer {
                peer_idx,
                target_idx,
            } => {
                let blocker = peer_idx as usize % peers;
                let blocked = target_idx as usize % peers;
                let Some(network) = self.machines[blocker].network.as_mut() else {
                    return;
                };
                #[allow(clippy::disallowed_methods, reason = "fuzz harness without tracing")]
                network.oracle.block(self.peers[blocked].public_key.clone());
                self.blocks.insert((blocker as PeerId, blocked as PeerId));
            }
            NetworkOperation::RotateKeys {
                gap,
                peer_set_size,
                scheme,
                keys,
                lagging,
                settle,
            } => {
                // Each rotation takes a fresh index shared by every peer that learns the set.
                let index = self.next_index + u64::from(gap % MAX_INDEX);
                self.next_index = index + 1;
                let size = (peer_set_size as usize).clamp(1, peers);
                let mut ids = BTreeSet::new();
                for _ in 0..size {
                    ids.insert((self.world.random::<u64>() as usize % peers) as PeerId);
                }
                let topo = self.topology();
                let members: Vec<_> = ids
                    .into_iter()
                    .map(|id| (id, selected(&topo, id, keys)))
                    .collect();
                self.rotated = true;
                self.report.rotations += 1;

                // Order per pair holds until some running peer learns a rotation, as only then
                // can a replacement link form.
                let running = self
                    .machines
                    .iter()
                    .map(|machine| machine.network.is_some());
                let learning = learners(running, lagging);
                if learning.is_empty() {
                    return;
                }
                self.expected.reorder();
                for id in learning {
                    let network = self.machines[id]
                        .network
                        .as_mut()
                        .expect("a learner is running");
                    N::rotate_keys(&mut network.oracle, index, &topo, &members, scheme).await;
                }
                if settle {
                    self.world.sleep(SETTLE).await;
                }
            }
        }
    }

    /// The address of every machine, in peer order.
    fn ips(&self) -> Vec<IpAddr> {
        self.machines
            .iter()
            .map(|machine| machine.host.ip())
            .collect()
    }

    async fn fault(&mut self, event: &FaultEvent) {
        let peers = self.machines.len();
        match event.fault {
            Fault::Crash { peer } => self.crash(peer as usize % peers),
            Fault::Restart { peer, new_port } => {
                let id = peer as usize % peers;
                self.restart(id, new_port && N::may_move(id as PeerId))
                    .await;
            }
            fault => {
                let ips = self.ips();
                self.faults.apply(&self.network, &ips, fault);
            }
        }
        self.report.faults += 1;
        self.world.sleep(event.delay).await;
    }

    /// Lifts every fault and restarts every down machine.
    async fn heal(&mut self) {
        let ips = self.ips();
        self.faults
            .lift(&self.network, &ips, !self.plant.skip_link_restore);
        for id in 0..self.machines.len() {
            if self.machines[id].network.is_none() {
                self.restart(id, false).await;
            }
        }
    }

    /// Registers [HostScheme::TRACKED_SETS] peer sets for `round` on every peer, each giving
    /// every pair judged in the round one dialer ([HostScheme::split]). They evict every older
    /// set, so no other set names a peer as one to dial.
    async fn track_round(&mut self, round: usize) {
        let topo = self.topology();
        let peers = self.machines.len();
        let first = self.next_index;
        self.next_index += N::TRACKED_SETS;
        for (id, machine) in self.machines.iter_mut().enumerate() {
            let network = machine
                .network
                .as_mut()
                .expect("every peer runs after the heal");
            let (primary, secondary) = N::split(round, id as PeerId, peers);
            for index in first..first + N::TRACKED_SETS {
                N::register_split(&mut network.oracle, index, &topo, &primary, &secondary).await;
            }
        }
    }

    /// Sends a probe from every running peer to the recipients of `pending` it has not
    /// reached yet.
    fn probe(&mut self, pending: &BTreeSet<(PeerId, PeerId)>) {
        for from in 0..self.machines.len() {
            let targets: Vec<_> = pending
                .iter()
                .filter(|&&(sender, _)| sender as usize == from)
                .map(|&(_, to)| self.peers[to as usize].public_key.clone())
                .collect();
            if targets.is_empty() {
                continue;
            }
            let payload = self.payload(PROBE_BYTES);
            let recipients = if targets.len() == 1 {
                Recipients::One(targets[0].clone())
            } else {
                Recipients::Some(targets)
            };
            self.submit(from, recipients, payload, true);
        }
    }

    /// The `RECONNECT` oracle, run right after [Self::heal]: the rounds of [HostScheme::rounds],
    /// each judging its own pairs within [HostScheme::reconnect_bound] of its start.
    async fn reconnect(&mut self) {
        let healed = self.world.current();
        let peers = self.machines.len();
        let bound = N::reconnect_bound(peers);
        let judged = judged_pairs(peers, &self.blocks, N::BOOTSTRAPPED);
        self.report.judged_pairs = judged.len();
        let mut closed = BTreeSet::new();
        // The first round's sets evict every set a rotation registered. A tracker then closes
        // each link under a suite that no set registers any more, a few actor steps later. That
        // round probes first after one probe interval, so no probe passes on such a link, and a
        // pair that delivered a probe stays connected for the later rounds.
        let mut evicting = self.rotated;
        for round in 0..N::rounds(peers) {
            let mut pending: BTreeSet<_> = judged
                .iter()
                .copied()
                .filter(|&(a, b)| N::round_of(a, b) == round)
                .collect();
            if pending.is_empty() {
                continue;
            }
            self.track_round(round).await;
            let total = pending.len();
            let started = self.world.current();
            let deadline = started + bound;
            let mut next_probe = started;
            if std::mem::take(&mut evicting) {
                next_probe += PROBE_INTERVAL;
            }
            while let Some(&(from, to)) = pending.first() {
                let now = self.world.current();
                assert!(
                    now < deadline,
                    "RECONNECT violated: {} of {total} pairs judged in round {round} delivered no \
                     probe within {bound:?} of the round's start, first {from} -> {to}",
                    pending.len(),
                );
                if now >= next_probe {
                    self.probe(&pending);
                    next_probe = now + PROBE_INTERVAL;
                }
                let wake = self.world.sleep_until(next_probe.min(deadline));
                let reads: Vec<BoxFuture<'_, Read<N>>> = self
                    .machines
                    .iter_mut()
                    .enumerate()
                    .filter(|(id, _)| !closed.contains(id))
                    .filter_map(|(id, machine)| {
                        let network = machine.network.as_mut()?;
                        Some(Box::pin(async move { (id, network.receiver.recv().await) })
                            as BoxFuture<'_, Read<N>>)
                    })
                    .collect();
                if reads.is_empty() {
                    wake.await;
                    continue;
                }
                let received = commonware_macros::select! {
                    (read, _, _) = select_all(reads) => Some(read),
                    _ = wake => None,
                };
                match received {
                    Some((to, Ok((sender, message)))) => {
                        let entry = self.deliver(to as PeerId, sender.clone(), message);
                        if entry.fresh {
                            let from = self.pk_to_id[&sender];
                            pending.remove(&(from, to as PeerId));
                        }
                    }
                    Some((id, Err(_))) => {
                        closed.insert(id);
                    }
                    None => {}
                }
            }
        }
        self.report.reconnect = self
            .world
            .current()
            .duration_since(healed)
            .unwrap_or_default();
    }

    fn finish(mut self) -> Report {
        self.report.digest = self.world.auditor().state();
        self.report
    }
}

/// Runs the input with harness-side faults planted.
fn run_planted<N: HostScheme>(input: FuzzInput, plant: Plant) -> Report {
    let FuzzInput { base, plan } = input;
    deterministic::Runner::seeded(base.seed).orchestrate(|world| async move {
        let mut cluster = Cluster::<N>::new(world, base.peers, plant).await;
        let operations = base.operations.len();
        let mut events = plan.events.iter().peekable();
        for (index, operation) in base.operations.into_iter().enumerate() {
            while let Some(event) = events.next_if(|event| event.position(operations) <= index) {
                cluster.fault(event).await;
            }
            cluster.operate(operation).await;
        }
        for event in events {
            cluster.fault(event).await;
        }
        cluster.heal().await;
        cluster.reconnect().await;
        cluster.finish()
    })
}

/// Runs one input and returns what it did. Panics on an oracle violation.
pub fn run<N: HostScheme>(input: FuzzInput) -> Report {
    run_planted::<N>(input, Plant::default())
}

/// Fuzzing entry point of the `lookup_hosts` and `discovery_hosts` targets.
pub fn fuzz<N: HostScheme>(input: FuzzInput) {
    run::<N>(input);
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::Metrics as _;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn decode(data: &[u8]) -> FuzzInput {
        FuzzInput::arbitrary_take_rest(Unstructured::new(data)).expect("every input decodes")
    }

    fn panic_message(result: std::thread::Result<Report>) -> String {
        let payload = result.expect_err("the planted fault must fire");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    }

    fn message(byte: u8) -> IoBuf {
        IoBuf::from(vec![byte; 4])
    }

    #[test]
    fn empty_input_has_empty_plan() {
        assert!(FaultPlan::draw(&[]).events.is_empty());
        assert!(decode(&[]).plan.events.is_empty());
    }

    #[test]
    fn plan_is_pure_bounded_and_ordered() {
        let mut faulty = 0;
        for byte in 0..=255u8 {
            let data = [byte, byte.wrapping_mul(7), 3, byte ^ 0x5a, 11];
            let plan = FaultPlan::draw(&data);
            assert_eq!(plan, FaultPlan::draw(&data));
            assert!(plan.events.len() <= MAX_FAULTS);
            assert!(plan.events.windows(2).all(|w| w[0].at <= w[1].at));
            for operations in [1, 7, 30] {
                assert!(
                    plan.events
                        .iter()
                        .all(|e| e.position(operations) <= operations)
                );
            }
            faulty += usize::from(!plan.events.is_empty());
        }
        assert!(faulty > 0);
    }

    #[test]
    fn plan_reads_only_the_tail() {
        let mut long = vec![9u8; 40];
        let plan = FaultPlan::draw(&long);
        long[0] = 1;
        assert_eq!(plan, FaultPlan::draw(&long));
    }

    #[test]
    fn base_decodes_as_the_old_targets() {
        for data in [&[][..], &[1, 2, 3, 4], &[0xff; 64]] {
            let old = BaseInput::arbitrary_take_rest(Unstructured::new(data)).unwrap();
            let new = decode(data).base;
            assert_eq!(format!("{old:?}"), format!("{new:?}"));
        }
    }

    #[test]
    fn pair_ends_differ() {
        for peers in 4..=8 {
            for a in 0..=255u8 {
                for b in [0, 1, 2, 3, 254, 255] {
                    let (x, y) = pair(a, b, peers);
                    assert!(x < peers && y < peers && x != y);
                }
            }
        }
    }

    #[test]
    fn integrity_drops_a_lost_prefix() {
        let mut expected = Expectations::default();
        for byte in 1..=3 {
            expected.expect(1, 0, message(byte), 0, false);
        }
        assert_eq!(expected.receivers(), vec![1]);
        let entry = expected.deliver(1, 0, &message(2)).unwrap();
        assert_eq!(entry.message, message(2));
        assert_eq!(
            expected.deliver(1, 0, &message(1)),
            Err(Violation::NotQueued)
        );
        expected.deliver(1, 0, &message(3)).unwrap();
        assert!(expected.receivers().is_empty());
        assert_eq!(expected.deliver(1, 0, &message(3)), Err(Violation::NoQueue));
    }

    #[test]
    fn integrity_after_reorder_takes_each_message_once_in_any_order() {
        let mut expected = Expectations::default();
        for byte in 1..=3 {
            expected.expect(1, 0, message(byte), 0, false);
        }
        expected.reorder();
        expected.deliver(1, 0, &message(3)).unwrap();
        expected.deliver(1, 0, &message(1)).unwrap();
        assert_eq!(
            expected.deliver(1, 0, &message(3)),
            Err(Violation::NotQueued)
        );
        expected.deliver(1, 0, &message(2)).unwrap();
        assert!(expected.receivers().is_empty());
        assert_eq!(expected.deliver(1, 0, &message(2)), Err(Violation::NoQueue));
    }

    #[test]
    fn rotation_reaches_running_peers_that_do_not_lag() {
        // Peer 3 is down and the others lag: nobody learns the set, so order per pair holds.
        assert!(learners([true, true, true, false], 0b0111).is_empty());
        assert!(learners([true; 4], u8::MAX).is_empty());
        assert_eq!(learners([true, true, true, false], 0), vec![0, 1, 2]);
        assert_eq!(learners([true, false, true, true], 0b0100), vec![0, 3]);
        assert_eq!(learners([true; 8], 0b1000_0000), vec![0, 1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn integrity_keeps_pairs_apart_and_marks_probes() {
        let mut expected = Expectations::default();
        expected.expect(1, 0, message(1), 0, false);
        expected.expect(1, 2, message(1), 3, true);
        let entry = expected.deliver(1, 2, &message(1)).unwrap();
        assert!(entry.fresh);
        assert_eq!(entry.epoch, 3);
        assert_eq!(expected.receivers(), vec![1]);
        assert!(!expected.deliver(1, 0, &message(1)).unwrap().fresh);
    }

    #[test]
    fn forget_drops_both_directions() {
        let mut expected = Expectations::default();
        expected.expect(1, 0, message(1), 0, false);
        expected.expect(0, 2, message(2), 0, false);
        expected.expect(2, 3, message(3), 0, false);
        expected.forget(0);
        assert_eq!(expected.receivers(), vec![2]);
        assert_eq!(expected.deliver(1, 0, &message(1)), Err(Violation::NoQueue));
    }

    #[test]
    fn judged_pairs_skip_blocks() {
        let all = judged_pairs(4, &BTreeSet::new(), false);
        assert_eq!(all.len(), 12);
        let blocks = BTreeSet::from([(1, 2), (3, 3)]);
        let judged = judged_pairs(4, &blocks, false);
        assert_eq!(judged.len(), 10);
        assert!(!judged.contains(&(1, 2)) && !judged.contains(&(2, 1)));
        assert!(judged.contains(&(3, 0)));
    }

    #[test]
    fn discovery_skips_the_pairs_of_peers_isolated_from_the_bootstrapper() {
        assert_eq!(judged_pairs(4, &BTreeSet::new(), true).len(), 12);
        let blocks = BTreeSet::from([(0, 2), (1, 3)]);
        let judged = judged_pairs(4, &blocks, true);
        assert_eq!(judged, BTreeSet::from([(0, 1), (1, 0), (0, 3), (3, 0)]));
        let reverse = judged_pairs(4, &BTreeSet::from([(2, 0)]), true);
        assert_eq!(reverse.len(), 6);
        assert!(reverse.iter().all(|&(a, b)| a != 2 && b != 2));
        let lookup = judged_pairs(4, &BTreeSet::from([(2, 0)]), false);
        assert_eq!(lookup.len(), 10);
    }

    /// Every judged pair is judged in one of the rounds; in its round exactly one end tracks
    /// the other as primary, and the other end tracks it as secondary.
    fn one_dialer<N: HostScheme>() {
        for peers in 4..=8 {
            let judged = judged_pairs(peers, &BTreeSet::new(), N::BOOTSTRAPPED);
            assert_eq!(judged.len(), peers * (peers - 1));
            for round in 0..N::rounds(peers) {
                let splits: Vec<_> = (0..peers)
                    .map(|id| N::split(round, id as PeerId, peers))
                    .collect();
                for (primary, secondary) in &splits {
                    assert_eq!(primary.len() + secondary.len(), peers);
                }
                for &(a, b) in judged.iter().filter(|&&(a, b)| N::round_of(a, b) == round) {
                    let dials = |x: PeerId, y: PeerId| splits[x as usize].0.contains(&y);
                    let accepts = |x: PeerId, y: PeerId| splits[x as usize].1.contains(&y);
                    assert!(dials(a, b) != dials(b, a), "round {round} pair {a} {b}");
                    assert!(dials(a, b) || accepts(a, b));
                    assert!(dials(b, a) || accepts(b, a));
                }
            }
            assert!(
                judged
                    .iter()
                    .all(|&(a, b)| N::round_of(a, b) < N::rounds(peers))
            );
        }
    }

    #[test]
    fn rounds_give_every_judged_pair_one_dialer() {
        one_dialer::<Lookup>();
        one_dialer::<Discovery>();
        // Gossip needs every peer to track the same discovery set.
        for round in 0..Discovery::rounds(8) {
            assert!(
                (1..8).all(|id| Discovery::split(round, id, 8) == Discovery::split(round, 0, 8))
            );
        }
    }

    #[test]
    fn bounds_cover_the_configured_attempts() {
        for peers in 4..=8 {
            for bound in [
                Lookup::reconnect_bound(peers),
                Discovery::reconnect_bound(peers),
            ] {
                assert!(bound >= Duration::from_secs(3 * 60));
            }
            assert!(Lookup::reconnect_bound(peers + 1) > Lookup::reconnect_bound(peers));
        }
    }

    #[test]
    fn every_move_takes_a_new_address() {
        // A run moves a peer at most once per fault event, and a control adds one more move.
        let moves = MAX_FAULTS as u16 + 1;
        let ip = host_ip(1);
        let addresses: BTreeSet<_> = (0..=moves).map(|m| address_after(ip, m)).collect();
        assert_eq!(addresses.len(), usize::from(moves) + 1);
        assert!(addresses.iter().all(|address| address.ip() == ip));
    }

    #[test]
    fn smoke() {
        for data in [&[][..], &[0], &[1, 2, 3, 4], &[0xff; 24], &[7; 9]] {
            run::<Lookup>(decode(data));
            run::<Discovery>(decode(data));
        }
    }

    /// Two rotations, one with a lagging peer and a settle, around sends, receives and a late
    /// registration, with a peer restarted on a new port between them.
    fn rotations() -> FuzzInput {
        let rotate = |keys, lagging, settle| NetworkOperation::RotateKeys {
            gap: 1,
            peer_set_size: 4,
            scheme: 1,
            keys,
            lagging,
            settle,
        };
        let send = |from_idx, msg_size| NetworkOperation::SendMessage {
            from_idx,
            num_recipients: 3,
            msg_size,
        };
        let operations = vec![
            send(0, 8),
            rotate(0b0110_0110, 0b0001, true),
            send(1, 0),
            NetworkOperation::ReceiveMessages,
            NetworkOperation::RegisterPeers {
                peer_idx: 2,
                index: 3,
                peer_set_size: 4,
            },
            rotate(0b1001, 0, false),
            send(2, 2),
            NetworkOperation::ReceiveMessages,
        ];
        let restart = FaultEvent {
            at: 128,
            fault: Fault::Restart {
                peer: 1,
                new_port: true,
            },
            delay: Duration::from_secs(1),
        };
        FuzzInput {
            base: BaseInput {
                seed: 4,
                operations,
                peers: 4,
            },
            plan: FaultPlan {
                events: vec![restart],
            },
        }
    }

    #[test]
    fn runs_repeat() {
        let faulty = [
            0x5au8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        ];
        assert!(!decode(&faulty).plan.events.is_empty());
        for data in [&[][..], &[1, 2, 3, 4], &faulty] {
            assert_eq!(run::<Lookup>(decode(data)), run::<Lookup>(decode(data)));
            assert_eq!(
                run::<Discovery>(decode(data)),
                run::<Discovery>(decode(data))
            );
        }
        assert_eq!(run::<Lookup>(rotations()), run::<Lookup>(rotations()));
        assert_eq!(run::<Discovery>(rotations()), run::<Discovery>(rotations()));
    }

    /// Data messages on channel 0 from peer `from` that peer `to`'s network received, read
    /// from the metrics of `to`'s host.
    fn received(cluster: &Cluster<Lookup>, to: usize, from: usize) -> u64 {
        let peer = format!("peer=\"{}\"", cluster.peers[from].public_key);
        let text = cluster.machines[to].host.context().encode();
        text.lines()
            .filter(|line| !line.starts_with('#') && line.contains("messages_received_total"))
            .filter(|line| line.contains(&peer) && line.contains("message=\"data_0\""))
            .map(|line| line.rsplit(' ').next().unwrap().parse::<u64>().unwrap())
            .sum()
    }

    /// A message in peer 1's mailbox when its sender, peer 0, crashes is read after the crash.
    ///
    /// Peer 0 sends until peer 1's network counts a data message from it, then crashes, and
    /// peer 1 reads once. The planted fault fires only if that read returns a message that peer
    /// 0 sent before the crash. The plant changes only the harness's expectations, so the
    /// healthy run reads the same message and matches it: the control is not blind.
    fn read_after_sender_crash(plant: Plant) -> Report {
        deterministic::Runner::seeded(1).orchestrate(|world| async move {
            let mut cluster = Cluster::<Lookup>::new(world, 4, plant).await;
            let recipient = cluster.peers[1].public_key.clone();
            let mut byte = 0u8;
            while received(&cluster, 1, 0) == 0 {
                byte = byte.checked_add(1).expect("peers 0 and 1 never connected");
                cluster.submit(0, Recipients::One(recipient.clone()), message(byte), false);
                cluster.world.sleep(Duration::from_secs(1)).await;
            }
            cluster.crash(0);
            cluster.read(1).await;
            cluster.finish()
        })
    }

    #[test]
    fn message_survives_its_senders_crash() {
        read_after_sender_crash(Plant::default());
        let planted = Plant {
            forget_at_crash: true,
            ..Plant::default()
        };
        let result = catch_unwind(AssertUnwindSafe(|| read_after_sender_crash(planted)));
        assert!(panic_message(result).starts_with("INTEGRITY violated"));
    }

    /// One direction from peer 0 to peer 1 fails, then the heal.
    ///
    /// The planted fault fires only if the reconnect check judges a pair. The judged pairs
    /// depend only on blocks, which this scenario has none of, so the healthy run judges the
    /// same pairs: the control is not blind.
    fn heal_after_failed_link(plant: Plant) -> Report {
        deterministic::Runner::seeded(2).orchestrate(|world| async move {
            let mut cluster = Cluster::<Lookup>::new(world, 4, plant).await;
            let event = FaultEvent {
                at: 0,
                fault: Fault::OneWay {
                    from: 0,
                    to: 0,
                    kind: OneWayKind::Fail,
                },
                delay: Duration::from_secs(1),
            };
            cluster.fault(&event).await;
            cluster.heal().await;
            cluster.reconnect().await;
            cluster.finish()
        })
    }

    /// Every discovery pair connects, peer 1 restarts on a new port, and every pair must
    /// connect again. Peers 2 and 3 dial peer 1 in round 1 and hold only its old address, so
    /// they reach it only after they learn the new one from the bootstrapper.
    #[test]
    fn moved_peer_is_reached_at_its_new_address() {
        deterministic::Runner::seeded(3).orchestrate(|world| async move {
            let mut cluster = Cluster::<Discovery>::new(world, 4, Plant::default()).await;
            cluster.heal().await;
            cluster.reconnect().await;
            cluster.restart(1, true).await;
            cluster.heal().await;
            cluster.reconnect().await;
        });
    }

    #[test]
    fn reconnect_fires_on_a_pair_that_cannot_connect() {
        heal_after_failed_link(Plant::default());
        let planted = Plant {
            skip_link_restore: true,
            ..Plant::default()
        };
        let result = catch_unwind(AssertUnwindSafe(|| heal_after_failed_link(planted)));
        assert!(panic_message(result).starts_with("RECONNECT violated"));
    }
}
