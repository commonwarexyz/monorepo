//! Fuzz the `simulated` network: channels, links, bandwidth and backlog limits, peer sets tracked
//! network-wide and per peer, and sends at both priorities.
//!
//! The input is a list of operations. When the input ends with [TAIL_MARKER], the bytes just
//! before the marker also give a list of extra operations, each run right after a chosen
//! operation, even if the operations were read from the same bytes. An input without the marker
//! runs the operations alone.
//!
//! One check, `DELIVERY`, judges every received message on its stream (recipient, sender,
//! channel). A link delivers in the order it transmits, and it transmits in send order, except
//! that a high-priority message passes low-priority messages waiting for the link. A message
//! waits only while an earlier transfer on its pair is still sending, which needs a bandwidth cap
//! on the sender's egress or the recipient's ingress. So a received message retires every earlier
//! message of its stream except low-priority messages that may have waited when it was sent. A
//! retired message may be missing only for a documented reason:
//!
//! - at the send: no link, a link that may lose messages, a pair whose peers do not both track
//!   each other, a recipient without that channel, or a sender's backlog limit when the message
//!   may wait and its queue may be full;
//! - after the send, until the message reaches the recipient's mailbox: `remove_link` of its
//!   link, `reset_peer_sets` of either peer, or a peer-set change after which its peers stop
//!   tracking each other. After each of these commands, the harness waits until the network has
//!   applied it and moves every message already in a mailbox into its own inbox, so only the
//!   messages still in flight are excused.
//!
//! `update_link`, bandwidth limits and lowering a backlog limit lose nothing. Each receive also
//! looks, without waiting, at every receiver that expects nothing, so a late copy is seen. After
//! the last operation, if a message that may not be lost is still missing, the harness lifts every
//! bandwidth cap, waits longer than any link can delay a message, and reads every receiver; a
//! message still missing then is lost. Empty messages carry no sequence number, so only their
//! number is judged.

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::codec::FixedSize;
use commonware_cryptography::{Signer, ed25519};
use commonware_p2p::{
    AddressableManager as _, Channel, Manager as _, Provider as _, Receiver as _, Recipients,
    Sender as _, TrackedPeers, simulated, types::Address,
};
use commonware_runtime::{Clock, IoBuf, Quota, Runner, Supervisor as _, deterministic};
use commonware_utils::{
    NZUsize, Probability,
    ordered::{Map, Set},
};
use futures::FutureExt as _;
use rand::RngExt as _;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque, hash_map},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    num::{NonZeroU32, NonZeroUsize},
    time::Duration,
};

const MAX_OPERATIONS: usize = 50;
const MAX_EXTRA_OPERATIONS: usize = 50;
const MAX_PEERS: usize = 16;
const MIN_PEERS: usize = 2;
const MAX_MSG_SIZE: u32 = 1024 * 1024;
const MAX_SLEEP_DURATION_MS: u64 = 1000;
const MAX_BACKLOG: u8 = 4;

/// The last bytes of an input that turn the bytes before them into extra operations.
pub const TAIL_MARKER: u32 = 0x3254_4d53;
const MARKER_SIZE: usize = size_of::<u32>();

/// Extra operations are read from at most this many bytes before the marker.
const TAIL_SIZE: usize = 512;

/// Each payload starts with as many low bytes of its run sequence number as it has.
const SEQUENCE_SIZE: usize = size_of::<u32>();

// A one-byte payload holds the low byte of its sequence number, which is unique while a run sends
// fewer than 256 messages.
const _: () = assert!(MAX_OPERATIONS + MAX_EXTRA_OPERATIONS < 256);

/// Default rate limit set high enough to not interfere with normal operation
const TEST_QUOTA: Quota = Quota::per_second(NonZeroU32::MAX);

/// Operations that can be performed on the simulated p2p network during fuzzing.
#[derive(Debug, Arbitrary)]
enum Operation {
    /// Register a new channel for a peer to send/receive messages.
    RegisterChannel {
        /// Index of the peer registering the channel.
        peer_idx: u8,
        /// Channel identifier
        channel_id: u8,
    },
    /// Send a message from one peer to another on a specific channel.
    SendMessage {
        /// Index of the peer sending the message.
        peer_idx: u8,
        /// Channel to send the message on.
        channel_id: u8,
        /// Index of the recipient peer.
        to_idx: u8,
        /// Size of the message payload in bytes.
        msg_size: usize,
    },
    /// Attempt to receive pending messages from all peers.
    ReceiveMessages,
    /// Add or update a network link between two peers with specific characteristics.
    AddLink {
        /// Index of the sender peer.
        from_idx: u8,
        /// Index of the receiver peer.
        to_idx: u8,
        /// Base latency in milliseconds.
        latency_ms: u16,
        /// Latency jitter in milliseconds.
        jitter: u16,
        /// Probability that a message is delivered successfully.
        success_rate: Probability,
    },
    /// Remove a network link between two peers.
    RemoveLink {
        /// Index of the sender peer.
        from_idx: u8,
        /// Index of the receiver peer.
        to_idx: u8,
    },
    /// Set bandwidth limits for a peer. Drives the runtime's max-min fair planner
    /// (`commonware_runtime::network::simulated::bandwidth`), which the network's links share
    /// with simulated sockets: `None` leaves the peer unlimited; `Some(0)` forces a saturated
    /// resource that freezes its flows at rate zero; matching caps across peers exercise
    /// equal-headroom ties in progressive filling.
    LimitBandwidth {
        /// Index of the peer whose bandwidth is being adjusted.
        peer_idx: u8,
        /// Egress (upload) cap in bytes/second; `None` for unlimited.
        egress_cap: Option<u32>,
        /// Ingress (download) cap in bytes/second; `None` for unlimited.
        ingress_cap: Option<u32>,
    },
    /// List currently blocked peers via `Oracle::blocked`.
    Blocked,
    /// Track a peer set via `Oracle::manager().track(...)`. `primary_mask`
    /// and `secondary_mask` are bitmaps over `peer_pks` selecting membership.
    TrackManager {
        id: u64,
        primary_mask: u16,
        secondary_mask: u16,
    },
    /// Track a peer set via `Oracle::socket_manager().track(...)`. Exercises
    /// the addressable-manager path; addresses are placeholders since the
    /// simulated network ignores them.
    TrackSocketManager {
        id: u64,
        primary_mask: u16,
        secondary_mask: u16,
    },
    /// Look up a tracked peer set via `Provider::peer_set`.
    PeerSetLookup { id: u64 },
    /// Subscribe to peer-set updates via `Provider::subscribe`.
    Subscribe,
}

/// Operations decoded from the input's tail.
#[derive(Debug, Arbitrary)]
enum ExtraOperation {
    /// Change a link in place via `Oracle::update_link`. `None` makes it reliable.
    UpdateLink {
        from_idx: u8,
        to_idx: u8,
        latency_ms: u16,
        jitter: u16,
        lossy: Option<Probability>,
    },
    /// Limit a peer's waiting queues via `Oracle::limit_backlog`; 0 removes the limit.
    LimitBacklog { peer_idx: u8, backlog: u8 },
    /// Empty a peer's peer sets via `Control::reset_peer_sets`.
    ResetPeerSets { peer_idx: u8 },
    /// Track a peer set for one peer via `Control::manager` or `Control::socket_manager`.
    TrackPeer {
        peer_idx: u8,
        socket: bool,
        id: u64,
        primary_mask: u16,
        secondary_mask: u16,
    },
    /// Look up a peer set through one peer's manager.
    PeerSetLookup { peer_idx: u8, socket: bool, id: u64 },
    /// Subscribe to one peer's peer-set updates.
    Subscribe { peer_idx: u8, socket: bool },
    /// Send a message at the given priority (operations send at high priority).
    SendMessage {
        peer_idx: u8,
        channel_id: u8,
        to_idx: u8,
        msg_size: u16,
        priority: bool,
    },
}

/// An [ExtraOperation] run right after operation `after % operations.len()`.
#[derive(Debug, Arbitrary)]
struct Extra {
    after: u8,
    op: ExtraOperation,
}

/// Input generated by the fuzzer for testing the simulated p2p network.
#[derive(Debug)]
pub struct FuzzInput {
    /// Random seed for deterministic execution.
    seed: u64,
    /// Sequence of operations to execute on the network.
    ///
    /// Length is in the range [1, MAX_OPERATIONS].
    operations: Vec<Operation>,
    /// Number of peers to create in the network.
    ///
    /// Must be in the range [MIN_PEERS, MAX_PEERS].
    num_peers: usize,
    /// Operations from the tail; empty unless the input ends with [TAIL_MARKER].
    extras: Vec<Extra>,
    /// The input's last 4 bytes as a little-endian word.
    last_word: u32,
}

impl FuzzInput {
    fn base(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
        let seed = u.arbitrary()?;
        let num_operations = u.int_in_range(1..=MAX_OPERATIONS)?;
        let mut operations = Vec::with_capacity(num_operations);
        for _ in 0..num_operations {
            operations.push(u.arbitrary()?);
        }
        let num_peers = u.int_in_range(MIN_PEERS..=MAX_PEERS)?;
        Ok(Self {
            seed,
            operations,
            num_peers,
            extras: Vec::new(),
            last_word: 0,
        })
    }

    /// Reads the extra operations of a whole input.
    fn extras(data: &[u8]) -> arbitrary::Result<Vec<Extra>> {
        let Some(split) = data.len().checked_sub(MARKER_SIZE) else {
            return Ok(Vec::new());
        };
        let (body, marker) = data.split_at(split);
        if last_word(marker) != TAIL_MARKER {
            return Ok(Vec::new());
        }
        let mut u = Unstructured::new(&body[body.len().saturating_sub(TAIL_SIZE)..]);
        let count = u.int_in_range(1..=MAX_EXTRA_OPERATIONS)?;
        (0..count).map(|_| u.arbitrary()).collect()
    }
}

/// The last 4 bytes of `data` as a little-endian word, or 0 for a shorter input.
fn last_word(data: &[u8]) -> u32 {
    data.last_chunk::<MARKER_SIZE>()
        .map_or(0, |bytes| u32::from_le_bytes(*bytes))
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let data = u.peek_bytes(u.len()).unwrap_or_default();
        let mut input = Self::base(u)?;
        input.extras = Self::extras(data)?;
        input.last_word = last_word(data);
        Ok(input)
    }
}

/// A fault planted between the receivers and the `DELIVERY` check, so tests can show that the
/// check fires. Fuzzing plants none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plant {
    /// Hide the first non-empty received message.
    Drop,
    /// Put the first non-empty received message back into its receiver, as a second delivery.
    Duplicate,
    /// Show the first non-empty received message after the next one from the same receiver.
    Swap,
    /// Hide the first received empty message.
    DropEmpty,
}

/// The peer sets each peer tracks, as the network keeps them with one tracked set per peer.
#[derive(Clone)]
struct Membership {
    /// Newest id tracked through the network-wide manager.
    newest: u64,
    /// Id and member mask of the set each peer tracks, `None` after a reset.
    peers: Vec<Option<(u64, u16)>>,
}

impl Membership {
    /// Every peer tracks the network-wide set 0 that holds all peers.
    fn new(peers: usize) -> Self {
        Self {
            newest: 0,
            peers: vec![Some((0, all_peers(peers))); peers],
        }
    }

    /// A network-wide set reaches every peer whose own set is older, if it is the newest.
    fn track_network(&mut self, id: u64, members: u16) {
        if id <= self.newest {
            return;
        }
        self.newest = id;
        for set in &mut self.peers {
            if set.is_none_or(|(newest, _)| id > newest) {
                *set = Some((id, members));
            }
        }
    }

    /// A peer replaces its set with a newer one.
    fn track_peer(&mut self, peer: usize, id: u64, members: u16) {
        let set = &mut self.peers[peer];
        if set.is_none_or(|(newest, _)| id > newest) {
            *set = Some((id, members));
        }
    }

    fn reset(&mut self, peer: usize) {
        self.peers[peer] = None;
    }

    fn tracks(&self, peer: usize, other: usize) -> bool {
        self.peers[peer].is_some_and(|(_, members)| (members >> other) & 1 == 1)
    }

    fn connectable(&self, a: usize, b: usize) -> bool {
        self.tracks(a, b) && self.tracks(b, a)
    }
}

/// Mask of the first `peers` peers.
const fn all_peers(peers: usize) -> u16 {
    if peers >= u16::BITS as usize {
        u16::MAX
    } else {
        (1 << peers) - 1
    }
}

/// (recipient, sender, channel)
type StreamKey = (usize, usize, u8);

struct Entry {
    message: IoBuf,
    high: bool,
    excused: bool,
    /// Seen in the recipient's mailbox, so the network can no longer lose it.
    arrived: bool,
    admission: Admission,
}

/// When a message was sent: the capped period of its pair, if the pair was capped; whether an
/// earlier transfer of that period may still have been sending, so the message may wait; and at
/// most how many messages of its priority may have been waiting before it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Admission {
    capped: Option<u64>,
    waits: bool,
    queued: usize,
}

/// The current capped period of a pair. Removing the last cap of a pair ends its period, because
/// the network then finishes every transfer of the pair at once; so does a cut of the pair, which
/// discards its transfers. Within a period, `busy` and `queued` are upper bounds: transfers that
/// finish as time passes are not seen.
#[derive(Default)]
struct Period {
    epoch: u64,
    /// A non-empty message was sent in this period, so a transfer may still be sending.
    busy: bool,
    /// Messages of each priority (low, high) sent while busy: an upper bound on each queue.
    queued: [usize; 2],
}

/// Messages a sender's channel has accepted for one recipient, and those already judged.
#[derive(Default)]
struct Stream {
    pending: VecDeque<Entry>,
    /// Empty messages carry no sequence number, so they are only counted.
    empty: Empties,
    received: Vec<IoBuf>,
    skipped: Vec<IoBuf>,
}

/// Counts of a stream's empty messages: all of them are alike, so only the totals are judged.
#[derive(Default)]
struct Empties {
    sent: usize,
    /// How many must arrive: those not excused, less those lost to a cut after the send.
    required: usize,
    received: usize,
}

/// The `DELIVERY` check.
#[derive(Default)]
struct Streams(BTreeMap<StreamKey, Stream>);

impl Streams {
    fn record(
        &mut self,
        key: StreamKey,
        message: IoBuf,
        high: bool,
        excused: bool,
        admission: Admission,
    ) {
        let stream = self.0.entry(key).or_default();
        if message.is_empty() {
            stream.empty.sent += 1;
            stream.empty.required += usize::from(!excused);
        } else {
            stream.pending.push_back(Entry {
                message,
                high,
                excused,
                arrived: false,
                admission,
            });
        }
    }

    /// Whether a message that may not be lost has not arrived yet.
    fn expecting(&self) -> bool {
        self.0.values().any(|stream| {
            stream.pending.iter().any(|entry| !entry.excused)
                || stream.empty.received < stream.empty.required
        })
    }

    /// Reports every message that may not be lost and never arrived.
    fn finish(&self) {
        for (&(to, from, channel), stream) in &self.0 {
            for entry in &stream.pending {
                assert!(
                    entry.excused,
                    "DELIVERY lost: a message from {from} to {to} on channel {channel} (len {}) never arrived",
                    entry.message.len()
                );
            }
            let missing = stream.empty.required.saturating_sub(stream.empty.received);
            assert!(
                missing == 0,
                "DELIVERY lost: {missing} empty messages from {from} to {to} on channel {channel} never arrived"
            );
        }
    }

    /// Excuse the pending messages not yet in a mailbox of every (sender, recipient) pair that
    /// `applies` selects. `delivered` counts each stream's empty messages in the inbox.
    fn excuse(
        &mut self,
        applies: impl Fn(usize, usize) -> bool,
        delivered: &BTreeMap<StreamKey, usize>,
    ) {
        for (key, stream) in self.0.iter_mut() {
            let &(to, from, _) = key;
            if applies(from, to) {
                for entry in stream.pending.iter_mut().filter(|entry| !entry.arrived) {
                    entry.excused = true;
                }
                let arrived = stream.empty.received + delivered.get(key).copied().unwrap_or(0);
                stream.empty.required = stream.empty.required.min(arrived);
            }
        }
    }

    /// A message seen in the recipient's mailbox can no longer be lost by the network.
    fn arrive(&mut self, key: StreamKey, message: &IoBuf) {
        let Some(stream) = self.0.get_mut(&key) else {
            return;
        };
        if let Some(entry) = stream
            .pending
            .iter_mut()
            .find(|entry| !entry.arrived && entry.message == *message)
        {
            entry.arrived = true;
            entry.excused = false;
        }
    }

    /// Receivers (recipient, channel) that still expect a message, in sorted order.
    fn waiting(&self) -> BTreeSet<(usize, u8)> {
        self.0
            .iter()
            .filter(|(_, stream)| {
                !stream.pending.is_empty() || stream.empty.received < stream.empty.sent
            })
            .map(|(&(to, _, channel), _)| (to, channel))
            .collect()
    }

    /// Judges a received message. A high message may pass an earlier low one admitted in the same
    /// capped period while the pair was busy: an upper bound, as that one may have started sending.
    fn receive(&mut self, key: StreamKey, message: &IoBuf) {
        let (to, from, channel) = key;
        let Some(stream) = self.0.get_mut(&key) else {
            panic!(
                "DELIVERY unexpected: nothing sent from {from} to {to} on channel {channel}, len {}",
                message.len()
            );
        };
        if message.is_empty() {
            assert!(
                stream.empty.received < stream.empty.sent,
                "DELIVERY unexpected: extra empty message from {from} to {to} on channel {channel}"
            );
            stream.empty.received += 1;
            return;
        }
        let Some(position) = stream.pending.iter().position(|e| e.message == *message) else {
            if stream.received.contains(message) {
                panic!(
                    "DELIVERY duplicated: from {from} to {to} on channel {channel}, len {}",
                    message.len()
                );
            }
            if stream.skipped.contains(message) {
                panic!(
                    "DELIVERY reordered: arrived after a later message from {from} to {to} on channel {channel}, len {}",
                    message.len()
                );
            }
            panic!(
                "DELIVERY unexpected: never sent from {from} to {to} on channel {channel}, len {}",
                message.len()
            );
        };

        // Only a high-priority message passes, and only low-priority messages that may have
        // waited when it was sent: in its capped period, behind an earlier transfer.
        let mut later = stream.pending.split_off(position);
        let delivered = later.pop_front().expect("position is in range");
        for entry in std::mem::take(&mut stream.pending) {
            if !entry.high
                && delivered.high
                && entry.admission.waits
                && entry.admission.capped == delivered.admission.capped
            {
                stream.pending.push_back(entry);
                continue;
            }
            assert!(
                entry.excused,
                "DELIVERY lost: a message from {from} to {to} on channel {channel} (len {}) was skipped by a later one",
                entry.message.len()
            );
            stream.skipped.push(entry.message);
        }
        stream.pending.append(&mut later);
        stream.received.push(delivered.message);
    }
}

/// What the network may do to a message, from the operations applied so far.
struct Delivery {
    index: BTreeMap<ed25519::PublicKey, usize>,
    /// Existing links, and whether each delivers every message.
    links: BTreeMap<(usize, usize), bool>,
    /// Backlog limit of each peer that has one.
    backlog: BTreeMap<usize, usize>,
    /// Whether each peer's egress and ingress are capped.
    caps: Vec<(bool, bool)>,
    /// Capped periods of the pairs that have had one.
    periods: BTreeMap<(usize, usize), Period>,
    /// Longest time a link set so far may delay a message.
    max_delay: Duration,
    /// Messages moved out of each receiver's mailbox and not yet read, oldest first.
    inbox: BTreeMap<(usize, u8), VecDeque<(ed25519::PublicKey, IoBuf)>>,
    membership: Membership,
    streams: Streams,
    plant: Option<Plant>,
    planted: bool,
    held: Option<(StreamKey, IoBuf)>,
}

impl Delivery {
    /// Whether a message accepted now may be dropped by the network.
    fn excused(&self, from: usize, to: usize, registered: bool, admission: Admission) -> bool {
        // A backlog limit drops only a message that waits and finds its queue full.
        !self.links.get(&(from, to)).copied().unwrap_or(false)
            || !self.membership.connectable(from, to)
            || !registered
            || self
                .backlog
                .get(&from)
                .is_some_and(|&limit| admission.waits && admission.queued >= limit)
    }

    fn capped(&self, from: usize, to: usize) -> bool {
        self.caps[from].0 || self.caps[to].1
    }

    /// Records a send on a pair and returns its admission. On a busy pair every message waits,
    /// empty or not; on an idle pair a non-empty message starts sending and an empty one is done.
    fn admit(&mut self, from: usize, to: usize, sending: bool, high: bool) -> Admission {
        // The network drops a send to itself, to a peer it may not reach, or without a link
        // before it can wait or keep the link busy.
        if !self.capped(from, to)
            || from == to
            || !self.links.contains_key(&(from, to))
            || !self.membership.connectable(from, to)
        {
            return Admission::default();
        }
        let period = self.periods.entry((from, to)).or_default();
        let queue = &mut period.queued[usize::from(high)];
        let admission = Admission {
            capped: Some(period.epoch),
            waits: period.busy,
            queued: *queue,
        };
        if period.busy {
            *queue += 1;
        }
        period.busy |= sending;
        admission
    }

    /// Sets a peer's caps; every pair left without a cap ends its period.
    fn limit(&mut self, peer: usize, caps: (bool, bool)) {
        self.caps[peer] = caps;
        let caps = &self.caps;
        for (&(from, to), period) in self.periods.iter_mut() {
            if !(caps[from].0 || caps[to].1) {
                *period = Period {
                    epoch: period.epoch + 1,
                    ..Period::default()
                };
            }
        }
    }

    /// A link set to `latency` and `jitter` (a standard deviation) delays a message by less than
    /// the latency plus 64 jitters: a normal sample drawn from a 64-bit float stays far below
    /// that.
    fn link_set(&mut self, latency: Duration, jitter: Duration) {
        self.max_delay = self.max_delay.max(latency + jitter * 64);
    }

    /// After a cut that discards the traffic in flight between the (sender, recipient) pairs
    /// `cut` selects: excuse what has not reached a mailbox, and start a new period for each
    /// pair, whose link is now idle.
    fn cut(&mut self, cut: impl Fn(usize, usize) -> bool) {
        let mut delivered: BTreeMap<StreamKey, usize> = BTreeMap::new();
        for (&(to, channel), queue) in &self.inbox {
            for (sender, message) in queue {
                if let Some(&from) = self.index.get(sender)
                    && message.is_empty()
                {
                    *delivered.entry((to, from, channel)).or_default() += 1;
                }
            }
        }
        self.streams.excuse(&cut, &delivered);
        for (&(from, to), period) in self.periods.iter_mut() {
            if cut(from, to) {
                *period = Period {
                    epoch: period.epoch + 1,
                    ..Period::default()
                };
            }
        }
    }

    fn take(&mut self, to: usize, channel: u8) -> Option<(ed25519::PublicKey, IoBuf)> {
        self.inbox.get_mut(&(to, channel))?.pop_front()
    }

    fn observe(&mut self, to: usize, channel: u8, sender: &ed25519::PublicKey, message: IoBuf) {
        let Some(&from) = self.index.get(sender) else {
            panic!("DELIVERY unexpected: message from unknown sender {sender}");
        };
        let key = (to, from, channel);
        let plant = match self.plant {
            _ if self.planted => None,
            Some(Plant::DropEmpty) => message.is_empty().then_some(Plant::DropEmpty),
            plant => plant.filter(|_| !message.is_empty()),
        };
        match plant {
            Some(plant) => match plant {
                Plant::Drop | Plant::DropEmpty => self.planted = true,
                Plant::Duplicate => {
                    self.planted = true;
                    self.streams.receive(key, &message);
                    self.inbox
                        .entry((to, channel))
                        .or_default()
                        .push_front((sender.clone(), message));
                }
                Plant::Swap => match self.held.take() {
                    Some((held, first)) if held == key => {
                        self.planted = true;
                        self.streams.receive(key, &message);
                        self.streams.receive(key, &first);
                    }
                    Some(other) => {
                        self.held = Some(other);
                        self.streams.receive(key, &message);
                    }
                    None => self.held = Some((key, message)),
                },
            },
            _ => self.streams.receive(key, &message),
        }
    }
}

/// Each (peer, channel) has one sender and one receiver for messages from all senders.
type Channels = HashMap<
    (usize, u8),
    (
        simulated::Sender<ed25519::PublicKey, deterministic::Context>,
        simulated::Receiver<ed25519::PublicKey>,
    ),
>;

struct Harness {
    context: deterministic::Context,
    oracle: simulated::Oracle<ed25519::PublicKey, deterministic::Context>,
    peers: Vec<ed25519::PublicKey>,
    channels: Channels,
    delivery: Delivery,
    sequence: u32,
}

impl Harness {
    fn peer(&self, idx: u8) -> usize {
        (idx as usize) % self.peers.len()
    }

    /// Registered receivers in sorted order.
    fn receivers(&self) -> Vec<(usize, u8)> {
        let mut receivers: Vec<_> = self.channels.keys().copied().collect();
        receivers.sort_unstable();
        receivers
    }

    /// Move every message already in a mailbox into the inbox.
    fn collect(&mut self) {
        for (to, channel) in self.receivers() {
            let (_, receiver) = self
                .channels
                .get_mut(&(to, channel))
                .expect("receiver is registered");
            while let Some(Ok((sender, message))) = receiver.recv().now_or_never() {
                if let Some(&from) = self.delivery.index.get(&sender) {
                    self.delivery.streams.arrive((to, from, channel), &message);
                }
                self.delivery
                    .inbox
                    .entry((to, channel))
                    .or_default()
                    .push_back((sender, message));
            }
        }
    }

    /// After a command that discards the traffic in flight between the (sender, recipient) pairs
    /// `cut` selects, excuse only the messages not yet in a mailbox. A command that was only
    /// queued (`queued`) is applied once the network replies to a later one.
    async fn cut(&mut self, queued: bool, cut: impl Fn(usize, usize) -> bool) {
        if queued {
            let _ = self.oracle.blocked().await;
        }
        self.collect();
        self.delivery.cut(cut);
    }

    /// A pair whose peers stop tracking each other loses the traffic in flight.
    async fn membership_changed(&mut self, before: Membership) {
        let peers = self.peers.len();
        let membership = &self.delivery.membership;
        let lost: BTreeSet<(usize, usize)> = (0..peers)
            .flat_map(|from| (0..peers).map(move |to| (from, to)))
            .filter(|&(from, to)| before.connectable(from, to) && !membership.connectable(from, to))
            .collect();
        if !lost.is_empty() {
            self.cut(true, |from, to| lost.contains(&(from, to))).await;
        }
    }

    fn send(&mut self, from: usize, channel: u8, to: usize, size: usize, priority: bool) {
        // Skip if sender channel not registered
        let Some((sender, _)) = self.channels.get_mut(&(from, channel)) else {
            return;
        };

        // Random payload that starts with the run's sequence number
        let mut bytes = vec![0u8; size];
        self.context.fill(&mut bytes[..]);
        let prefix = size.min(SEQUENCE_SIZE);
        bytes[..prefix].copy_from_slice(&self.sequence.to_le_bytes()[..prefix]);
        self.sequence += 1;
        let message = IoBuf::from(bytes);

        // Success only means accepted for transmission, not guaranteed delivery
        let accepted = sender.send(
            Recipients::One(self.peers[to].clone()),
            message.clone(),
            priority,
        );

        // Track the message only if the network accepted this recipient.
        if accepted.iter().any(|pk| pk == &self.peers[to]) {
            let registered = self.channels.contains_key(&(to, channel));
            let admission = self.delivery.admit(from, to, !message.is_empty(), priority);
            let excused = self.delivery.excused(from, to, registered, admission);
            self.delivery.streams.record(
                (to, from, channel),
                message,
                priority,
                excused,
                admission,
            );
        }
    }

    /// After the last operation: if a message that may not be lost is missing, lift every cap,
    /// so waiting transfers finish at once, and wait longer than any link delays a message. Then
    /// judge every unread message and report what never arrived.
    async fn finish(&mut self) {
        if self.delivery.streams.expecting() {
            for idx in 0..self.peers.len() {
                if self.delivery.caps[idx] != (false, false)
                    && self
                        .oracle
                        .limit_bandwidth(self.peers[idx].clone(), None, None)
                        .await
                        .is_ok()
                {
                    self.delivery.limit(idx, (false, false));
                }
            }
            let drain = self.delivery.max_delay + Duration::from_millis(MAX_SLEEP_DURATION_MS);
            self.context.sleep(drain).await;
        }
        self.collect();
        for (to, channel) in self.receivers() {
            while let Some((sender, message)) = self.delivery.take(to, channel) {
                self.delivery.observe(to, channel, &sender, message);
            }
        }
        self.delivery.streams.finish();
    }

    async fn apply(&mut self, op: Operation) {
        match op {
            Operation::RegisterChannel {
                peer_idx,
                channel_id,
            } => {
                let idx = self.peer(peer_idx);

                // Only register if not already registered
                if let hash_map::Entry::Vacant(e) = self.channels.entry((idx, channel_id))
                    && let Ok((sender, receiver)) = self
                        .oracle
                        .control(self.peers[idx].clone())
                        .register(channel_id as u64, TEST_QUOTA)
                        .await
                {
                    e.insert((sender, receiver));
                }
            }

            Operation::SendMessage {
                peer_idx,
                channel_id,
                to_idx,
                msg_size,
            } => {
                let from = self.peer(peer_idx);
                let to = self.peer(to_idx);

                // Clamp message size to not exceed max (accounting for channel overhead)
                let msg_size = msg_size.clamp(0, MAX_MSG_SIZE as usize - Channel::SIZE);
                self.send(from, channel_id, to, msg_size, true);
            }

            Operation::ReceiveMessages => {
                // Try one message from each receiver that still expects one
                for (to, channel) in self.delivery.streams.waiting() {
                    if let Some((sender, message)) = self.delivery.take(to, channel) {
                        self.delivery.observe(to, channel, &sender, message);
                        continue;
                    }

                    // Skip if receiver hasn't registered this channel
                    let Some((_, receiver)) = self.channels.get_mut(&(to, channel)) else {
                        continue;
                    };

                    commonware_macros::select! {
                        result = receiver.recv() => {
                            let Ok((sender, message)) = result else {
                                continue; // Receive error
                            };
                            self.delivery.observe(to, channel, &sender, message);
                        },
                        _ = self.context.sleep(Duration::from_millis(MAX_SLEEP_DURATION_MS)) => {
                            continue; // Timeout - message may not have arrived yet
                        }
                    }
                }

                // A receiver that expects nothing must hold nothing: look without waiting
                let waiting = self.delivery.streams.waiting();
                for (to, channel) in self.receivers() {
                    if waiting.contains(&(to, channel)) {
                        continue;
                    }
                    let message = match self.delivery.take(to, channel) {
                        Some(message) => Some(message),
                        None => {
                            let (_, receiver) = self
                                .channels
                                .get_mut(&(to, channel))
                                .expect("receiver is registered");
                            receiver.recv().now_or_never().and_then(Result::ok)
                        }
                    };
                    if let Some((sender, message)) = message {
                        self.delivery.observe(to, channel, &sender, message);
                    }
                }
            }

            Operation::AddLink {
                from_idx,
                to_idx,
                latency_ms,
                jitter,
                success_rate,
            } => {
                let from = self.peer(from_idx);
                let to = self.peer(to_idx);
                let link = simulated::Link {
                    latency: Duration::from_millis(latency_ms as u64),
                    jitter: Duration::from_millis(jitter as u64),
                    success_rate,
                };
                let (latency, jitter) = (link.latency, link.jitter);
                if self
                    .oracle
                    .add_link(self.peers[from].clone(), self.peers[to].clone(), link)
                    .await
                    .is_ok()
                {
                    self.delivery.link_set(latency, jitter);
                    self.delivery
                        .links
                        .insert((from, to), success_rate.is_one());
                }
            }

            Operation::RemoveLink { from_idx, to_idx } => {
                let from = self.peer(from_idx);
                let to = self.peer(to_idx);

                // Removal discards the link's traffic that is not yet due
                if self
                    .oracle
                    .remove_link(self.peers[from].clone(), self.peers[to].clone())
                    .await
                    .is_ok()
                {
                    self.delivery.links.remove(&(from, to));
                    self.cut(false, |sender, recipient| sender == from && recipient == to)
                        .await;
                }
            }

            Operation::LimitBandwidth {
                peer_idx,
                egress_cap,
                ingress_cap,
            } => {
                let idx = self.peer(peer_idx);
                if self
                    .oracle
                    .limit_bandwidth(
                        self.peers[idx].clone(),
                        egress_cap.map(|c| c as usize),
                        ingress_cap.map(|c| c as usize),
                    )
                    .await
                    .is_ok()
                {
                    self.delivery
                        .limit(idx, (egress_cap.is_some(), ingress_cap.is_some()));
                }
            }

            Operation::Blocked => {
                let _ = self.oracle.blocked().await;
            }

            Operation::TrackManager {
                id,
                primary_mask,
                secondary_mask,
            } => {
                let primary = mask_to_set(primary_mask, &self.peers);
                let secondary = mask_to_set(secondary_mask, &self.peers);
                let mut manager = self.oracle.manager();
                let _ = manager.track(id, TrackedPeers::new(primary, secondary));
                self.track_network(id, primary_mask | secondary_mask).await;
            }

            Operation::TrackSocketManager {
                id,
                primary_mask,
                secondary_mask,
            } => {
                let primary = mask_to_address_map(primary_mask, &self.peers);
                let secondary = mask_to_address_map(secondary_mask, &self.peers);
                let mut socket_manager = self.oracle.socket_manager();
                let _ = socket_manager.track(id, TrackedPeers::new(primary, secondary));
                self.track_network(id, primary_mask | secondary_mask).await;
            }

            Operation::PeerSetLookup { id } => {
                let mut manager = self.oracle.manager();
                let _ = manager.peer_set(id).await;
            }

            Operation::Subscribe => {
                let mut manager = self.oracle.manager();
                let _ = manager.subscribe().await;
            }
        }
    }

    async fn track_network(&mut self, id: u64, mask: u16) {
        let members = mask & all_peers(self.peers.len());
        let before = self.delivery.membership.clone();
        self.delivery.membership.track_network(id, members);
        self.membership_changed(before).await;
    }

    async fn apply_extra(&mut self, op: ExtraOperation) {
        match op {
            ExtraOperation::UpdateLink {
                from_idx,
                to_idx,
                latency_ms,
                jitter,
                lossy,
            } => {
                let from = self.peer(from_idx);
                let to = self.peer(to_idx);
                let success_rate = lossy.unwrap_or(commonware_utils::probability!(1.0));
                let link = simulated::Link {
                    latency: Duration::from_millis(latency_ms as u64),
                    jitter: Duration::from_millis(jitter as u64),
                    success_rate,
                };
                let (latency, jitter) = (link.latency, link.jitter);
                if self
                    .oracle
                    .update_link(self.peers[from].clone(), self.peers[to].clone(), link)
                    .await
                    .is_ok()
                {
                    self.delivery.link_set(latency, jitter);
                    self.delivery
                        .links
                        .insert((from, to), success_rate.is_one());
                }
            }

            ExtraOperation::LimitBacklog { peer_idx, backlog } => {
                let idx = self.peer(peer_idx);
                let messages = NonZeroUsize::new((backlog % (MAX_BACKLOG + 1)) as usize);
                if self
                    .oracle
                    .limit_backlog(self.peers[idx].clone(), messages)
                    .await
                    .is_ok()
                {
                    match messages {
                        Some(limit) => self.delivery.backlog.insert(idx, limit.get()),
                        None => self.delivery.backlog.remove(&idx),
                    };
                }
            }

            ExtraOperation::ResetPeerSets { peer_idx } => {
                let idx = self.peer(peer_idx);
                self.oracle
                    .control(self.peers[idx].clone())
                    .reset_peer_sets();
                self.delivery.membership.reset(idx);
                self.cut(true, |sender, recipient| sender == idx || recipient == idx)
                    .await;
            }

            ExtraOperation::TrackPeer {
                peer_idx,
                socket,
                id,
                primary_mask,
                secondary_mask,
            } => {
                let idx = self.peer(peer_idx);
                let control = self.oracle.control(self.peers[idx].clone());
                if socket {
                    let primary = mask_to_address_map(primary_mask, &self.peers);
                    let secondary = mask_to_address_map(secondary_mask, &self.peers);
                    let _ = control
                        .socket_manager()
                        .track(id, TrackedPeers::new(primary, secondary));
                } else {
                    let primary = mask_to_set(primary_mask, &self.peers);
                    let secondary = mask_to_set(secondary_mask, &self.peers);
                    let _ = control
                        .manager()
                        .track(id, TrackedPeers::new(primary, secondary));
                }
                let members = (primary_mask | secondary_mask) & all_peers(self.peers.len());
                let before = self.delivery.membership.clone();
                self.delivery.membership.track_peer(idx, id, members);
                self.membership_changed(before).await;
            }

            ExtraOperation::PeerSetLookup {
                peer_idx,
                socket,
                id,
            } => {
                let control = self.oracle.control(self.peers[self.peer(peer_idx)].clone());
                if socket {
                    let _ = control.socket_manager().peer_set(id).await;
                } else {
                    let _ = control.manager().peer_set(id).await;
                }
            }

            ExtraOperation::Subscribe { peer_idx, socket } => {
                let control = self.oracle.control(self.peers[self.peer(peer_idx)].clone());
                if socket {
                    let _ = control.socket_manager().subscribe().await;
                } else {
                    let _ = control.manager().subscribe().await;
                }
            }

            ExtraOperation::SendMessage {
                peer_idx,
                channel_id,
                to_idx,
                msg_size,
                priority,
            } => {
                let from = self.peer(peer_idx);
                let to = self.peer(to_idx);
                self.send(from, channel_id, to, msg_size as usize, priority);
            }
        }
    }
}

/// Main fuzzing entry point for testing the simulated p2p network.
pub fn fuzz(input: FuzzInput) {
    let last_word = input.last_word;
    run(input, None);

    // Compare the input's end with the marker once more, after the run. libFuzzer mutates with
    // the operands of only a few recent comparisons, and the run's own comparisons replace the
    // one made while decoding; this one is still there when the next input is mutated.
    std::hint::black_box(std::hint::black_box(last_word) == TAIL_MARKER);
}

/// Runs `input` with `plant` (none when fuzzing) and returns the runtime's audit state.
pub fn run(input: FuzzInput, plant: Option<Plant>) -> String {
    let num_peers = input.num_peers;

    let p2p_cfg = simulated::Config {
        max_size: MAX_MSG_SIZE,
        max_peers_per_set: NZUsize!(num_peers),
        disconnect_on_block: false,
        tracked_peer_sets: NZUsize!(1),
    };

    let executor = deterministic::Runner::seeded(input.seed);
    executor.start(|mut context| async move {
        // Generate peer identities
        let mut peer_pks = Vec::new();
        for _ in 0..num_peers {
            let signer = ed25519::PrivateKey::from_seed(context.random());
            peer_pks.push(signer.public_key());
        }

        // Create the simulated network and oracle for controlling it
        let (network, oracle) = simulated::Network::new_with_peers(
            context.child("network"),
            p2p_cfg,
            peer_pks.iter().cloned(),
        )
        .await;
        let _network_handle = network.start();

        // Each extra runs right after the operation in its slot
        let mut slots: Vec<Vec<ExtraOperation>> =
            input.operations.iter().map(|_| Vec::new()).collect();
        for extra in input.extras {
            let slot = extra.after as usize % slots.len();
            slots[slot].push(extra.op);
        }

        let mut harness = Harness {
            context,
            oracle,
            delivery: Delivery {
                index: peer_pks.iter().cloned().zip(0..).collect(),
                links: BTreeMap::new(),
                backlog: BTreeMap::new(),
                caps: vec![(false, false); num_peers],
                periods: BTreeMap::new(),
                max_delay: Duration::ZERO,
                inbox: BTreeMap::new(),
                membership: Membership::new(num_peers),
                streams: Streams::default(),
                plant,
                planted: false,
                held: None,
            },
            peers: peer_pks,
            channels: HashMap::new(),
            sequence: 0,
        };
        for (op, extras) in input.operations.into_iter().zip(slots) {
            harness.apply(op).await;
            for extra in extras {
                harness.apply_extra(extra).await;
            }
        }
        harness.finish().await;
        harness.context.auditor().state()
    })
}

/// Select a subset of `peers` whose index bits are set in `mask`.
fn mask_to_set(mask: u16, peers: &[ed25519::PublicKey]) -> Set<ed25519::PublicKey> {
    let selected = peers
        .iter()
        .enumerate()
        .filter(|(i, _)| *i < 16 && (mask >> i) & 1 == 1)
        .map(|(_, pk)| pk.clone());
    Set::from_iter_dedup(selected)
}

/// Build an address map for the peers selected by `mask`. The simulated
/// network ignores addresses, so any placeholder is fine.
fn mask_to_address_map(
    mask: u16,
    peers: &[ed25519::PublicKey],
) -> Map<ed25519::PublicKey, Address> {
    let addr = Address::Symmetric(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)));
    let selected = peers
        .iter()
        .enumerate()
        .filter(|(i, _)| *i < 16 && (mask >> i) & 1 == 1)
        .map(|(_, pk)| (pk.clone(), addr.clone()));
    Map::from_iter_dedup(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    const RELIABLE: Probability = commonware_utils::probability!(1.0);

    /// Index of the operation after which [two_sends] has linked its peers.
    const LINKED: u8 = 2;
    /// Index of the first send of [two_sends].
    const FIRST_SEND: u8 = 3;

    fn input(
        num_peers: usize,
        operations: Vec<Operation>,
        extras: Vec<(u8, ExtraOperation)>,
    ) -> FuzzInput {
        FuzzInput {
            seed: 0,
            operations,
            num_peers,
            extras: extras
                .into_iter()
                .map(|(after, op)| Extra { after, op })
                .collect(),
            last_word: 0,
        }
    }

    const fn register(peer_idx: u8) -> Operation {
        Operation::RegisterChannel {
            peer_idx,
            channel_id: 0,
        }
    }

    const fn link(from_idx: u8, to_idx: u8) -> Operation {
        Operation::AddLink {
            from_idx,
            to_idx,
            latency_ms: 10,
            jitter: 0,
            success_rate: RELIABLE,
        }
    }

    /// A link whose messages are due as soon as they are sent.
    const fn instant_link(from_idx: u8, to_idx: u8) -> Operation {
        Operation::AddLink {
            from_idx,
            to_idx,
            latency_ms: 0,
            jitter: 0,
            success_rate: RELIABLE,
        }
    }

    const fn limit_egress() -> Operation {
        Operation::LimitBandwidth {
            peer_idx: 0,
            egress_cap: Some(1_000),
            ingress_cap: None,
        }
    }

    const fn limit_backlog(backlog: u8) -> ExtraOperation {
        ExtraOperation::LimitBacklog {
            peer_idx: 0,
            backlog,
        }
    }

    const fn send(peer_idx: u8, to_idx: u8) -> Operation {
        Operation::SendMessage {
            peer_idx,
            channel_id: 0,
            to_idx,
            msg_size: 8,
        }
    }

    const fn send_extra(msg_size: u16, priority: bool) -> ExtraOperation {
        ExtraOperation::SendMessage {
            peer_idx: 0,
            channel_id: 0,
            to_idx: 1,
            msg_size,
            priority,
        }
    }

    /// Peer 0 sends two messages to peer 1 over a reliable link, and peer 1 reads both.
    fn two_sends(num_peers: usize, extras: Vec<(u8, ExtraOperation)>) -> FuzzInput {
        input(
            num_peers,
            vec![
                register(0),
                register(1),
                link(0, 1),
                send(0, 1),
                send(0, 1),
                Operation::ReceiveMessages,
                Operation::ReceiveMessages,
            ],
            extras,
        )
    }

    /// Peer 0 sends one message to peer 1, and peer 1 reads twice.
    fn one_send() -> FuzzInput {
        input(
            2,
            vec![
                register(0),
                register(1),
                link(0, 1),
                send(0, 1),
                Operation::ReceiveMessages,
                Operation::ReceiveMessages,
            ],
            Vec::new(),
        )
    }

    /// Peer 0 sends A over a link with no latency, `cut` runs while A waits in the mailbox,
    /// `restore` lets peer 0 send again, then peer 0 sends B and peer 1 reads both.
    fn cut_after_delivery(
        cut: Operation,
        extras: Vec<(u8, ExtraOperation)>,
        restore: Operation,
    ) -> FuzzInput {
        input(
            2,
            vec![
                register(0),
                register(1),
                instant_link(0, 1),
                send(0, 1),
                cut,
                restore,
                send(0, 1),
                Operation::ReceiveMessages,
                Operation::ReceiveMessages,
            ],
            extras,
        )
    }

    /// Peer 0 sends to peers 1 and 2, so a receive polls two receivers.
    fn fan_out() -> FuzzInput {
        input(
            3,
            vec![
                register(0),
                register(1),
                register(2),
                link(0, 1),
                link(0, 2),
                send(0, 1),
                send(0, 2),
                Operation::ReceiveMessages,
                Operation::ReceiveMessages,
            ],
            Vec::new(),
        )
    }

    /// Under an egress cap, a long low-priority message, then a short low and a short high one:
    /// the high one may pass the waiting low one.
    fn priority() -> FuzzInput {
        let mut operations = vec![
            register(0),
            register(1),
            link(0, 1),
            Operation::LimitBandwidth {
                peer_idx: 0,
                egress_cap: Some(1_000),
                ingress_cap: None,
            },
        ];
        operations.extend((0..8).map(|_| Operation::ReceiveMessages));
        input(
            2,
            operations,
            vec![
                (3, send_extra(2_000, false)),
                (3, send_extra(100, false)),
                (3, send_extra(100, true)),
            ],
        )
    }

    fn decode(bytes: &[u8]) -> FuzzInput {
        FuzzInput::arbitrary_take_rest(Unstructured::new(bytes)).expect("every input decodes")
    }

    fn panic_of(input: FuzzInput, plant: Option<Plant>) -> Option<String> {
        catch_unwind(AssertUnwindSafe(|| {
            run(input, plant);
        }))
        .err()
        .map(|payload| {
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default()
        })
    }

    /// The healthy run passes and the planted run panics with `prefix`.
    fn control(scenario: impl Fn() -> FuzzInput, plant: Plant, prefix: &str) {
        assert_eq!(panic_of(scenario(), None), None);
        let message = panic_of(scenario(), Some(plant)).expect("the planted fault must fire");
        assert!(message.starts_with(prefix), "{message}");
    }

    #[test]
    fn tail_needs_the_marker_at_the_end() {
        let marker = TAIL_MARKER.to_le_bytes();
        let ops =
            |input: &FuzzInput| format!("{:?}", (input.seed, &input.operations, input.num_peers));
        let plain = decode(&[0x11; 64]);
        assert!(plain.extras.is_empty());
        assert!(
            decode(&[&[0x11; 64][..], &marker[1..]].concat())
                .extras
                .is_empty()
        );
        assert!(
            decode(&[&[0x11; 64][..], &marker, &[0]].concat())
                .extras
                .is_empty()
        );
        assert!(decode(&marker[1..]).extras.is_empty());

        // The marker alone, and the marker after bytes the operations also read.
        assert!(!decode(&marker).extras.is_empty());
        let marked = decode(&[&[0x11; 64][..], &marker].concat());
        assert!(!marked.extras.is_empty());

        // The operations read the input from its start as before the marker existed: bytes
        // after the ones they use do not change them.
        let zeros = [0u8; 64];
        let mut u = Unstructured::new(&zeros);
        FuzzInput::base(&mut u).unwrap();
        let used = zeros.len() - u.len();
        assert!(used < zeros.len());
        let longer = decode(&[&zeros[..used], &[0x22; 600], &marker].concat());
        assert_eq!(ops(&decode(&zeros)), ops(&longer));
        assert!(!longer.extras.is_empty());
    }

    #[test]
    fn membership_follows_the_documented_rules() {
        let mut membership = Membership::new(3);
        assert!(membership.connectable(0, 1) && membership.connectable(1, 2));

        // A network-wide set that is not newer is ignored.
        membership.track_network(0, 0b001);
        assert!(membership.connectable(0, 1));

        // A newer network-wide set replaces the set of every peer.
        membership.track_network(5, 0b011);
        assert!(membership.connectable(0, 1));
        assert!(!membership.connectable(0, 2));

        // A peer that moved ahead on its own skips older network-wide sets.
        membership.track_peer(2, 9, 0b111);
        membership.track_network(7, 0b110);
        assert!(membership.connectable(0, 2));
        assert!(!membership.connectable(0, 1));

        // A peer set that is not newer than the peer's own is ignored.
        membership.track_peer(0, 7, 0b001);
        assert!(membership.tracks(0, 1));

        // A reset peer tracks nobody and takes the next set of any id.
        membership.reset(1);
        assert!(!membership.connectable(1, 2));
        membership.track_network(8, 0b111);
        assert!(membership.connectable(1, 2));
        membership.reset(0);
        membership.track_peer(0, 1, 0b010);
        assert!(membership.connectable(0, 1));
        assert!(!membership.connectable(0, 2));
    }

    fn message(sequence: u8) -> IoBuf {
        IoBuf::from(vec![sequence, 0xee])
    }

    const KEY: StreamKey = (1, 0, 0);
    const FREE: Admission = Admission {
        capped: None,
        waits: false,
        queued: 0,
    };
    const CAPPED: Admission = Admission {
        capped: Some(0),
        waits: false,
        queued: 0,
    };
    const WAITING: Admission = Admission {
        capped: Some(0),
        waits: true,
        queued: 0,
    };

    #[test]
    #[should_panic(expected = "DELIVERY lost")]
    fn streams_report_a_high_message_passing_a_low_one_that_never_waited() {
        let mut streams = Streams::default();
        streams.record(KEY, message(0), false, false, CAPPED);
        streams.record(KEY, message(1), true, false, CAPPED);
        streams.receive(KEY, &message(1));
    }

    #[test]
    #[should_panic(expected = "DELIVERY lost")]
    fn streams_report_a_high_message_from_a_later_period_passing() {
        let mut streams = Streams::default();
        streams.record(KEY, message(0), false, false, WAITING);
        let later = Admission {
            capped: Some(1),
            ..WAITING
        };
        streams.record(KEY, message(1), true, false, later);
        streams.receive(KEY, &message(1));
    }

    #[test]
    #[should_panic(expected = "DELIVERY lost")]
    fn streams_report_a_message_that_never_arrived() {
        let mut streams = Streams::default();
        streams.record(KEY, message(0), true, true, FREE);
        streams.record(KEY, message(1), true, false, FREE);
        assert!(streams.expecting());
        streams.finish();
    }

    #[test]
    fn streams_accept_order_excused_losses_and_priority_passing() {
        let mut streams = Streams::default();
        streams.record(KEY, message(0), true, false, FREE);
        streams.record(KEY, message(1), true, true, FREE);
        streams.record(KEY, message(2), false, false, WAITING);
        streams.record(KEY, message(3), true, false, CAPPED);
        streams.record(KEY, IoBuf::default(), true, false, FREE);
        streams.receive(KEY, &message(0));
        streams.receive(KEY, &IoBuf::default());

        // 1 is excused; 3 is high and passes the waiting low 2.
        streams.receive(KEY, &message(3));
        streams.receive(KEY, &message(2));
        assert!(streams.waiting().is_empty());
    }

    #[test]
    #[should_panic(expected = "DELIVERY lost")]
    fn streams_report_a_skipped_message() {
        let mut streams = Streams::default();
        streams.record(KEY, message(0), true, false, FREE);
        streams.record(KEY, message(1), true, false, FREE);
        streams.receive(KEY, &message(1));
    }

    #[test]
    #[should_panic(expected = "DELIVERY lost")]
    fn streams_report_a_low_message_passing_a_high_one() {
        let mut streams = Streams::default();
        streams.record(KEY, message(0), true, false, FREE);
        streams.record(KEY, message(1), false, false, FREE);
        streams.receive(KEY, &message(1));
    }

    #[test]
    #[should_panic(expected = "DELIVERY reordered")]
    fn streams_report_a_late_excused_message() {
        let mut streams = Streams::default();
        streams.record(KEY, message(0), true, true, FREE);
        streams.record(KEY, message(1), true, false, FREE);
        streams.receive(KEY, &message(1));
        streams.receive(KEY, &message(0));
    }

    #[test]
    #[should_panic(expected = "DELIVERY duplicated")]
    fn streams_report_a_second_copy() {
        let mut streams = Streams::default();
        streams.record(KEY, message(0), true, false, FREE);
        streams.receive(KEY, &message(0));
        streams.receive(KEY, &message(0));
    }

    #[test]
    #[should_panic(expected = "DELIVERY unexpected")]
    fn streams_report_a_message_never_sent() {
        let mut streams = Streams::default();
        streams.record(KEY, message(0), true, false, FREE);
        streams.receive(KEY, &message(1));
    }

    #[test]
    #[should_panic(expected = "DELIVERY unexpected")]
    fn streams_report_an_extra_empty_message() {
        let mut streams = Streams::default();
        streams.record(KEY, IoBuf::default(), true, false, FREE);
        streams.receive(KEY, &IoBuf::default());
        streams.receive(KEY, &IoBuf::default());
    }

    #[test]
    fn streams_excuse_only_the_selected_pairs() {
        let mut streams = Streams::default();
        let other = (2, 0, 0);
        for key in [KEY, other] {
            streams.record(key, message(key.0 as u8), true, false, FREE);
            streams.record(key, message(key.0 as u8 + 10), true, false, FREE);
        }
        streams.excuse(|from, to| from == 0 && to == 1, &BTreeMap::new());
        streams.receive(KEY, &message(11));
        let skipped = catch_unwind(AssertUnwindSafe(|| streams.receive(other, &message(12))));
        assert!(skipped.is_err());
    }

    #[test]
    fn planted_loss_is_caught() {
        control(|| two_sends(2, Vec::new()), Plant::Drop, "DELIVERY lost");
    }

    #[test]
    fn planted_duplicate_is_caught() {
        // The copy follows the last expected message, so only the look at idle receivers sees it.
        control(one_send, Plant::Duplicate, "DELIVERY duplicated");
    }

    #[test]
    fn planted_reorder_is_caught() {
        // Peer 1 registers the channel after both sends, so both are excused at the send, but
        // before they arrive, so both arrive.
        let late = || {
            input(
                2,
                vec![
                    register(0),
                    link(0, 1),
                    send(0, 1),
                    send(0, 1),
                    register(1),
                    Operation::ReceiveMessages,
                    Operation::ReceiveMessages,
                ],
                Vec::new(),
            )
        };
        control(late, Plant::Swap, "DELIVERY reordered");
    }

    #[test]
    fn backlog_excuses_only_a_full_queue() {
        // Under an egress cap with a backlog limit of 1: the first message starts at once, the
        // second waits in an empty queue, and only the third finds the queue full. So the third
        // is excused (the healthy run passes although it never arrives) and the first is not.
        let full = || {
            input(
                2,
                vec![
                    register(0),
                    register(1),
                    link(0, 1),
                    limit_egress(),
                    send(0, 1),
                    send(0, 1),
                    send(0, 1),
                    Operation::ReceiveMessages,
                    Operation::ReceiveMessages,
                    Operation::ReceiveMessages,
                ],
                vec![(3, limit_backlog(1))],
            )
        };
        control(full, Plant::Drop, "DELIVERY lost");
    }

    /// A low then a high message on one stream, after `before` on a reliable link.
    fn low_then_high(before: Vec<Operation>) -> FuzzInput {
        let mut operations = vec![register(0), register(1), link(0, 1)];
        operations.extend(before);
        let last = operations.len() as u8 - 1;
        operations.extend([Operation::ReceiveMessages, Operation::ReceiveMessages]);
        input(
            2,
            operations,
            vec![(last, send_extra(8, false)), (last, send_extra(8, true))],
        )
    }

    #[test]
    fn uncapped_priority_excuses_no_loss() {
        // Without a cap nothing waits, so the high message cannot pass the low one.
        control(|| low_then_high(Vec::new()), Plant::Drop, "DELIVERY lost");
    }

    #[test]
    fn capped_head_is_not_passed() {
        // The low message starts at once on the idle link, so the high one waits behind it.
        control(
            || low_then_high(vec![limit_egress()]),
            Plant::Drop,
            "DELIVERY lost",
        );
    }

    #[test]
    #[should_panic(expected = "DELIVERY lost: 1 empty messages")]
    fn streams_count_required_empty_messages() {
        let mut streams = Streams::default();
        streams.record(KEY, IoBuf::default(), true, true, FREE);
        streams.record(KEY, IoBuf::default(), true, false, FREE);
        streams.receive(KEY, &IoBuf::default());
        streams.finish();
        streams.record(KEY, IoBuf::default(), true, false, FREE);
        streams.finish();
    }

    #[test]
    fn empty_loss_is_caught() {
        let empty = || {
            input(
                2,
                vec![
                    register(0),
                    register(1),
                    link(0, 1),
                    Operation::SendMessage {
                        peer_idx: 0,
                        channel_id: 0,
                        to_idx: 1,
                        msg_size: 0,
                    },
                    Operation::ReceiveMessages,
                    Operation::ReceiveMessages,
                ],
                Vec::new(),
            )
        };
        control(empty, Plant::DropEmpty, "DELIVERY lost");
    }

    #[test]
    fn relinked_backlog_excuses_no_loss() {
        // A starts and B waits under a cap with a backlog limit of 1; removing the link discards
        // both, so C starts at once on the new link and cannot meet the backlog.
        let relinked = || {
            input(
                2,
                vec![
                    register(0),
                    register(1),
                    link(0, 1),
                    limit_egress(),
                    send(0, 1),
                    send(0, 1),
                    Operation::RemoveLink {
                        from_idx: 0,
                        to_idx: 1,
                    },
                    link(0, 1),
                    send(0, 1),
                    Operation::ReceiveMessages,
                    Operation::ReceiveMessages,
                ],
                vec![(3, limit_backlog(1))],
            )
        };
        control(relinked, Plant::Drop, "DELIVERY lost");
    }

    #[test]
    fn sends_without_a_link_keep_no_link_busy() {
        // Without a link the network drops A and B before they can wait; C starts at once.
        let unlinked = || {
            input(
                2,
                vec![
                    register(0),
                    register(1),
                    limit_egress(),
                    send(0, 1),
                    send(0, 1),
                    link(0, 1),
                    send(0, 1),
                    Operation::ReceiveMessages,
                    Operation::ReceiveMessages,
                ],
                vec![(2, limit_backlog(1))],
            )
        };
        control(unlinked, Plant::Drop, "DELIVERY lost");
    }

    #[test]
    fn relinked_low_message_is_not_passed() {
        // A keeps the capped link busy until the link is removed; on the new link low B starts
        // at once and high C waits behind it, so C may not pass B.
        let relinked = || {
            input(
                2,
                vec![
                    register(0),
                    register(1),
                    link(0, 1),
                    limit_egress(),
                    send(0, 1),
                    Operation::RemoveLink {
                        from_idx: 0,
                        to_idx: 1,
                    },
                    link(0, 1),
                    Operation::ReceiveMessages,
                    Operation::ReceiveMessages,
                ],
                vec![(6, send_extra(8, false)), (6, send_extra(8, true))],
            )
        };
        control(relinked, Plant::Swap, "DELIVERY lost");
    }

    #[test]
    fn final_loss_is_caught() {
        // No later message follows; the end of the run finds it missing.
        control(one_send, Plant::Drop, "DELIVERY lost");
    }

    #[test]
    fn backlog_without_cap_excuses_no_loss() {
        let limited = || two_sends(2, vec![(LINKED, limit_backlog(1))]);
        control(limited, Plant::Drop, "DELIVERY lost");
    }

    #[test]
    fn removal_excuses_no_delivered_message() {
        let removed = || {
            cut_after_delivery(
                Operation::RemoveLink {
                    from_idx: 0,
                    to_idx: 1,
                },
                Vec::new(),
                instant_link(0, 1),
            )
        };
        control(removed, Plant::Drop, "DELIVERY lost");
    }

    #[test]
    fn reset_excuses_no_delivered_message() {
        // The reset runs after the blocked list, and peer 0 tracks both peers again before B.
        let reset = || {
            cut_after_delivery(
                Operation::Blocked,
                vec![
                    (4, ExtraOperation::ResetPeerSets { peer_idx: 0 }),
                    (
                        4,
                        ExtraOperation::TrackPeer {
                            peer_idx: 0,
                            socket: false,
                            id: 1,
                            primary_mask: 0b11,
                            secondary_mask: 0,
                        },
                    ),
                ],
                Operation::Blocked,
            )
        };
        control(reset, Plant::Drop, "DELIVERY lost");
    }

    #[test]
    fn update_link_excuses_no_loss() {
        let updated = || {
            two_sends(
                2,
                vec![(
                    FIRST_SEND,
                    ExtraOperation::UpdateLink {
                        from_idx: 0,
                        to_idx: 1,
                        latency_ms: 10,
                        jitter: 0,
                        lossy: None,
                    },
                )],
            )
        };
        control(updated, Plant::Drop, "DELIVERY lost");
    }

    #[test]
    fn reset_of_another_peer_excuses_no_loss() {
        let reset = || {
            two_sends(
                3,
                vec![(FIRST_SEND, ExtraOperation::ResetPeerSets { peer_idx: 2 })],
            )
        };
        control(reset, Plant::Drop, "DELIVERY lost");
    }

    #[test]
    fn documented_drops_pass() {
        // A removed link and a reset sender discard the first message in flight.
        let relinked = two_sends(2, Vec::new());
        let mut operations = relinked.operations;
        operations.insert(
            4,
            Operation::RemoveLink {
                from_idx: 0,
                to_idx: 1,
            },
        );
        operations.insert(5, link(0, 1));
        run(input(2, operations, Vec::new()), None);

        run(
            two_sends(
                2,
                vec![
                    (FIRST_SEND, ExtraOperation::ResetPeerSets { peer_idx: 0 }),
                    (
                        FIRST_SEND,
                        ExtraOperation::TrackPeer {
                            peer_idx: 0,
                            socket: false,
                            id: 1,
                            primary_mask: 0b11,
                            secondary_mask: 0,
                        },
                    ),
                ],
            ),
            None,
        );

        // The high message may arrive before the waiting low one.
        run(priority(), None);
    }

    #[test]
    fn runs_repeat() {
        for scenario in [|| decode(&[]), fan_out, priority] {
            assert_eq!(run(scenario(), None), run(scenario(), None));
        }
    }

    #[test]
    fn small_inputs_do_not_panic() {
        let marker = TAIL_MARKER.to_le_bytes();
        let marked = [&[0u8; 16][..], &[0x5a; 96], &marker].concat();
        for bytes in [&[][..], &[0u8; 32][..], &[0xff; 256][..], &marked[..]] {
            fuzz(decode(bytes));
        }
    }
}
