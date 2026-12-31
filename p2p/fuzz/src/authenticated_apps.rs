//! The resolver and the buffered broadcast engine side by side over the authenticated `lookup`
//! network, with a Byzantine peer and host faults, on one simulated machine per peer.
//!
//! # Threat model
//!
//! Four or five peers run [lookup] on their own hosts of [deterministic::Runner::orchestrate].
//! Every honest peer runs a [resolver::Engine] on channel 0 and a [buffered::Engine] on channel
//! 1 of its one network, and both engines use the network's oracle as their peer provider and
//! blocker. The middle peer (`peers / 2`) is Byzantine: its network runs the honest code, but the
//! harness drives both of its channels. It ignores requests, answers them with corrupt values or
//! `Error`, sends frames that do not decode on either channel, floods fresh or repeated requests,
//! broadcasts valid messages (fresh ones or copies of honest ones), and writes random bytes to an
//! honest listener on a raw connection without a handshake.
//!
//! Every peer tracks the peer sets of the `lookup_hosts` target: a peer dials the peers numbered
//! up to it (its primary peers) and accepts the peers numbered above it (secondary peers). The
//! resolver fetches from every peer of the latest set; the buffered engine caches messages only
//! from primary peers but answers subscribers whatever peer sends the message. Buffers are small:
//! the actors' mailboxes hold one to 32 messages, sockets have a send window and a read buffer of
//! 256 B to 64 KiB, and one honest peer may have a slower channel quota than the others. Each value
//! has a ground truth of 16 to 256 bytes. Honest producers serve the ground truth of the keys they
//! hold, after a delay of up to 20 ms, and answer `Error` for the others.
//!
//! # Operations and faults
//!
//! The input's operations fetch keys (also targeted at chosen peers), cancel, retain and clear
//! fetches, publish keys, broadcast fresh or duplicate messages, subscribe to and get messages,
//! fire bursts of fetches and broadcasts, track fresh peer sets that leave peers out, make the
//! Byzantine peer act, and sleep. The input's tail gives a fault plan of the `lookup_hosts`
//! target ([FaultPlan]): crash and restart machines, partition and heal pairs, take machines
//! offline, fail or blackhole one direction of a link, and cap bandwidth. A restart starts a fresh
//! network and fresh engines on the machine's port or, when the plan moves it, on the next port;
//! after a move every running peer tracks a fresh peer set with the new address. Producers keep
//! their keys.
//!
//! # Phases
//!
//! 1. The operations and faults run, and the always-on oracles are read after each of them.
//! 2. The heal lifts every fault, restarts every down machine and the Byzantine machine, clears
//!    every honest resolver, tracks the full sets again, and publishes the resolver probe key and
//!    the error-retry key on every honest producer. Then the harness waits for the queues to
//!    drain (the quiet wait below) without sending anything.
//! 3. The recovery checks: every honest peer broadcasts a probe to every peer, and again to the
//!    honest peers that have not received it; once every probe arrived, every honest peer
//!    fetches the probe key from its successor among the honest peers. Then, one at a time, every
//!    honest peer that does not block the Byzantine peer fetches the error-retry key from it
//!    alone; once the Byzantine peer reads the request, the fetch gains the peer's successor as a
//!    target and the Byzantine peer answers `Error`. Then the Byzantine peer sends every honest
//!    peer that does not block it one blockable frame. Under the long `block_duration` every
//!    honest peer that blocks it then fetches the probe key from any peer, one at a time; under
//!    the short one the Byzantine peer answers every request honestly from then on, and right
//!    after the block-report check every honest peer fetches a key only the Byzantine peer holds,
//!    so the fetch meets the block and waits for it to expire.
//!
//! A run that is still executing after twice the longest time its steps can take (the run cap
//! below) panics with `runtime timeout`.
//!
//! # Oracles
//!
//! Always on, under every configuration:
//!
//! - `RESOLVER_INTEGRITY`: every subscriber the consumer receives was attached by a fetch of the
//!   harness to that key on that incarnation of the peer, no subscriber appears twice in one
//!   delivery or is delivered again after the consumer completed it, every value the consumer
//!   receives is the key's ground truth or a corrupt value the Byzantine peer's sender accepted
//!   for that peer and key, and every value the consumer accepts is the key's ground truth.
//! - `BROADCAST_INTEGRITY`: every message a subscription or a `get` returns has the requested
//!   digest and equals the harness's copy of the message with that digest.
//! - `BLOCK_NO_HONEST`: the blocked set an honest peer's network reports
//!   ([commonware_p2p::Blocker::blocked]) holds no honest peer.
//! - `BLOCK_CAUSE`: an honest peer's blocked set holds the Byzantine peer only once the
//!   Byzantine peer's sender accepted for it a frame that does not decode or a value that is not
//!   the ground truth (an `Error` answer, a valid message or a request is no cause), and the
//!   Byzantine peer's own network blocks nobody.
//! - `ACTOR_LIVENESS`: on every running machine the network and both engines keep running, and
//!   the Byzantine peer's channels never close.
//! - `CROSS_CHANNEL_BLOCK_ISOLATION`, under the long `block_duration`: once an honest peer's
//!   network reports the Byzantine peer blocked, after [ISOLATION_GRACE] (the cut-off) the honest
//!   peer fetches a key from the Byzantine peer alone, and the Byzantine peer sends it a fresh
//!   message that only it ever sends (which the honest peer subscribes to first) and a request
//!   for a key only it ever requests from that incarnation. Neither may reach the honest engines,
//!   whichever channel caused the block, and from the cut-off on the honest resolver hands its
//!   sender no request for the Byzantine peer ("A blocked peer is skipped until the network
//!   unblocks it"). Judged until the honest peer restarts, and only for what happens before its
//!   start plus `block_duration`.
//!
//! After the heal and the quiet wait:
//!
//! - `RESOLVER_RECOVERY`: every honest peer resolves the probe key from its successor and, under
//!   the long `block_duration`, every honest peer that blocks the Byzantine peer resolves it from
//!   any peer.
//! - `BROADCAST_RECOVERY`: every honest peer receives every other honest peer's probe.
//! - `ERROR_RETRY`: an `Error` answer to a live request prompts a retry and blocks nobody ("If it
//!   fails, the peer sends an error response, prompting the requester to retry"). An error-retry
//!   fetch sends its first request to the Byzantine peer, its only target, and the Byzantine
//!   sender accepts an `Error` for it at `T_err`; the fetch sends no other request before
//!   `T_err`; its first request after `T_err` leaves before the first request could time out; it
//!   ends with the key only after a request to the honest target after `T_err`, and the consumer
//!   receives the key before that request could time out; and the peer's network does not report
//!   the Byzantine peer blocked while the fetch runs and for [BLOCK_MARGIN] after. Send, answer
//!   and delivery stamps carry one sequence, so events of the same clock time keep their order.
//! - `UNBLOCK_RECOVERY`, under the short `block_duration`: every honest peer, blocking the
//!   Byzantine peer from the block-report check, resolves the key only the Byzantine peer holds,
//!   so the block expires, the pair reconnects and the resolver uses the peer again.
//! - `BLOCK_BOUND`: after the error-retry check, every honest peer that does not block the
//!   Byzantine peer gets one blockable frame from it over the healed connection, alternately a
//!   channel-1 frame that does not decode and a corrupt answer to a fetch the honest peer targets
//!   at it, and its network reports the block in time. Frames before the heal are not judged:
//!   faults, full queues and expired quotas may drop them in contract.
//!
//! # Post-heal bounds and the quota-sizing contract
//!
//! A resolver stall caused by a channel quota (rate and burst) sized too small for the payload
//! size, the bandwidth and `fetch_timeout` is a configuration mistake, not a defect. So the
//! liveness oracles run only after every fault is lifted, with sizes inside that contract, and
//! every other oracle runs under any sizing. With `ft` the fetch timeout, `rd` the retry delay,
//! `iv(r)` the refill interval of peer `r`'s quota and `B(s, r)` the messages the senders of `s`
//! accepted for `r` on both channels so far:
//!
//! - `reconnect = RECONNECT_CYCLES * (cooldown + cooldown / 2 + dial_timeout + handshake_timeout)
//!   + dial_frequency * peers`, the reconnect bound of the `lookup_hosts` target.
//! - The quiet wait ends at `heal + reconnect + READ_WRITE_TIMEOUT + max over pairs of
//!   (B(s, r) + 1) * iv(r) + QUIET_MARGIN`, recomputed while `B` grows. A connection's receive
//!   loop waits for each frame's channel quota in order, so a frame waits behind every earlier
//!   frame of its pair on both channels.
//! - `BROADCAST_RECOVERY` holds at `quiet + RECOVERY_ATTEMPTS * PROBE_INTERVAL`, the probes being
//!   sent again every `PROBE_INTERVAL` (5 s, as in the host targets) to the peers that have not
//!   received them.
//! - Once every broadcast probe arrived (at `probed`), `RESOLVER_RECOVERY` holds at
//!   `probed + RECOVERY_ATTEMPTS * (ft + rd) + MAX_PRODUCER_DELAY`.
//! - `ERROR_RETRY` expects the first request within `RECOVERY_ATTEMPTS * (ft + rd) +
//!   MAX_PRODUCER_DELAY` of the fetch's start. No blockable frame leaves the Byzantine peer between
//!   the heal and the check, and the quiet wait lasts more than `reconnect` after the heal, so a
//!   block of the short `block_duration` from before the heal has expired and the pair has
//!   reconnected; a peer that blocks the Byzantine peer under the long `block_duration` is skipped.
//!   It judges the other parts against `ft`, the time after which the resolver gives up a
//!   request, from the send times its sender wrapper stamps, the time the Byzantine sender
//!   accepted the `Error` and the delivery times the consumer stamps. Nothing crosses the honest
//!   peer and the Byzantine peer on channel 0 between the quiet wait and the fetch, so the first
//!   request, the `Error` (one runtime step after the read) and the retry after `rd` meet full
//!   quotas: the `Error` leaves within the transfers and that step, and the next request after at
//!   most `rd` plus the transfers, below the shortest `ft` (500 ms against an `rd` of at most
//!   200 ms). Later answers are not judged for promptness, since a run of them may exhaust a
//!   quota. The honest target holds the key, its quota toward the peer has carried one answer
//!   since the quiet wait (of a burst of at least [SLOW_QUOTA]), and it answers within
//!   `MAX_PRODUCER_DELAY` plus the transfers. The resolver samples peers with replacement, so it
//!   may keep picking the Byzantine peer: a fetch that sent its prompt retry and no request to the
//!   honest target `(ERROR_PICKS + 2 * RECOVERY_ATTEMPTS) * (ft + rd) + MAX_PRODUCER_DELAY` after
//!   its first request is cancelled, its resolution is not judged, and the report counts it.
//! - `BLOCK_BOUND` holds `iv(byz) + iv(h) + BLOCK_MARGIN` after the start of the check for a
//!   channel-1 frame and `rd + 2 * iv(h) + iv(byz) + BLOCK_MARGIN` for a corrupt answer, with `h`
//!   the honest peer and `byz` the Byzantine peer: the quotas admit each frame and its answer, and
//!   the engine decodes or judges it and reports the block.
//! - The fetch of an honest peer that blocks the Byzantine peer resolves within
//!   `RECOVERY_ATTEMPTS * (ft + rd) + MAX_PRODUCER_DELAY` of its start.
//! - `UNBLOCK_RECOVERY` holds `block_duration + reconnect + RECOVERY_ATTEMPTS * (ft + rd) +
//!   MAX_PRODUCER_DELAY` after the start of its check: every block started before it, so it
//!   expires within `block_duration`, and the pair then reconnects within `reconnect`.
//! - Time spent on an isolation challenge meanwhile extends each bound.
//!
//! The run cap is twice the sum of: the startup, each operation's longest wait, each fault
//! event's delay, `ISOLATION_GRACE + CHALLENGE_WAIT` per incarnation of each honest peer (one per
//! fault event plus two), the quiet wait with `B` replaced by its largest value for that time
//! and those incarnations, and the bounds above with the slowest quota of the input (the
//! error-retry bound of the first request, its wait, `ft` and [BLOCK_MARGIN] once per honest
//! peer, and the fetches of the blockers or the unblock check, whichever the block duration
//! runs).
//!
//! Inside the contract: values are at most [MAX_VALUE] bytes, the heal lifts every bandwidth
//! cap, and the quiet wait leaves every queue empty and every quota refilled. Then each direction
//! of an honest pair carries at most one frame at a time: one broadcast probe per
//! `PROBE_INTERVAL` while the broadcast probes run, then one resolver request or answer per `ft`
//! (each requester asks its successor, and the successor answers once), then, one peer at a time,
//! the requests of an error-retry fetch and their `Error` answers (judged only where no quota can
//! hold them up) and one request and answer with the successor, then one blockable frame
//! or one request and its answer between each honest peer and the Byzantine peer, then the
//! fetches of the honest peers that block the Byzantine peer, one at a time, or one unblock
//! request and its answer between each honest peer and the Byzantine peer. That fits the smallest
//! mailbox (one message), the smallest burst, and the slowest refill rate ([SLOW_QUOTA] per second
//! against a shortest `ft` of 500 ms), so one attempt takes at most the producer delay against
//! `ft`, and the bounds leave two attempts to spare.

use crate::{
    Lookup, NetworkScheme, PeerId, PeerInfo, Topology, handshake,
    hosts::{
        self, BASE_PORT, Fault, FaultPlan, Faults, HostScheme as _, OneWayKind, PROBE_INTERVAL,
        RECONNECT_CYCLES, address_after, host_ip,
    },
};
use arbitrary::{Arbitrary, Unstructured};
use bytes::Bytes;
use commonware_actor::{Feedback, Unreliable};
use commonware_broadcast::{Broadcaster as _, buffered};
use commonware_codec::{
    Buf, Encode as _, EncodeSize, RangeCfg, Read, ReadExt as _, ReadRangeExt as _, Write,
};
use commonware_cryptography::{
    ChaCha20Poly1305, Digested, Digestible, Hasher as _, Sha256, Signer as _, ed25519, sha256,
};
use commonware_p2p::{
    BlockedSubscription, Blocker as _, CheckedSender, LimitedSender, Receiver as _, Recipients,
    Sender as _,
    authenticated::{lookup, peer_set_limit},
};
use commonware_parallel::Sequential;
use commonware_resolver::{
    Consumer, Delivery, Fetch, Resolver as _, TargetedResolver as _, p2p as resolver,
};
use commonware_runtime::{
    BufMut, Clock as _, Handle, IoBuf, IoBufs, Network as _, Quota, Sink as _, Spawner as _,
    Supervisor as _,
    deterministic::{self, Context, Host, World, network::Oracle},
};
use commonware_stream::{cups::Cups, sake::Sake};
use commonware_utils::{
    NZDuration, NZU32, NZUsize, NonZeroDuration,
    channel::{
        oneshot::{self, error::TryRecvError},
        ring,
    },
    ordered::Set,
    sync::Mutex,
    vec::NonEmptyVec,
};
use futures::FutureExt as _;
use rand::{RngExt as _, seq::SliceRandom as _};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    mem,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    sync::Arc,
    task::{Context as TaskContext, Waker},
    time::{Duration, SystemTime},
};

const MIN_PEERS: usize = 4;
const MAX_PEERS: usize = 5;
const MAX_OPERATIONS: usize = 32;

/// Channel of the resolver.
const CHANNEL_RESOLVER: u64 = 0;

/// Channel of the buffered broadcast engine.
const CHANNEL_BROADCAST: u64 = 1;

/// Channels each peer registers.
const CHANNELS: u32 = 2;

/// Peer sets each network tracks: a fresh set that leaves a peer out keeps it in the union for
/// one more update.
const TRACKED_SETS: NonZeroUsize = NZUsize!(2);

/// Mask of a peer set that keeps every peer.
const FULL_MASK: u8 = u8::MAX;

/// The actors' mailbox sizes a run draws from.
const MAILBOX_SIZES: [usize; 3] = [32, 4, 1];

/// The runtime's send window and read buffer, per socket direction, that a run draws from.
const SOCKET_BUFFERS: [usize; 3] = [64 * 1024, 4 * 1024, 256];

/// Messages per second each channel admits per peer.
const QUOTA: u32 = 16;

/// Messages per second each channel of the slow peer admits per peer.
pub const SLOW_QUOTA: u32 = 4;

/// Cached messages per sender a run draws from.
const DEQUE_SIZES: [usize; 3] = [2, 4, 8];

/// Block durations a run draws from: longer than any judged window, or short enough to expire
/// within the run.
const BLOCK_DURATIONS: [Duration; 2] = [Duration::from_secs(3_600), Duration::from_secs(2)];

/// Index of the short block duration.
const SHORT_BLOCK: usize = 1;

/// Fetch timeouts a run draws from.
const FETCH_TIMEOUTS: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_millis(1_500),
    Duration::from_millis(3_000),
];

/// Fetch retry delays a run draws from.
const RETRY_DELAYS: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_millis(50),
    Duration::from_millis(200),
];

/// Delay of the Byzantine peer's first answer to an error-retry fetch after it gave the fetch
/// its honest target. The runtime polls the resolver, woken by the new target, no later than the
/// step that sends the answer, and the answer still has to cross the network, so the resolver
/// takes the target first.
const ERROR_DEFER: Duration = Duration::from_millis(1);

/// Largest delay of an honest producer, in milliseconds.
const MAX_PRODUCER_DELAY_MS: u8 = 20;

/// Largest delay of an honest producer.
const MAX_PRODUCER_DELAY: Duration = Duration::from_millis(MAX_PRODUCER_DELAY_MS as u64);

/// Keys the operations fetch, as `key % KEY_SPACE`.
const KEY_SPACE: u8 = 32;

/// Keys below this one start held by every honest producer but one.
const HELD_KEYS: u8 = 24;

/// Key every honest producer holds after the heal, fetched by the resolver recovery check.
const PROBE_KEY: u8 = KEY_SPACE;

/// Key only the Byzantine peer holds, fetched by the unblock recovery check.
const UNBLOCK_KEY: u8 = KEY_SPACE + 1;

/// Key an honest peer that blocked the Byzantine peer fetches from the Byzantine peer alone:
/// its resolver must not request it while the block lasts.
const BLOCKED_KEY: u8 = KEY_SPACE + 2;

/// Key the block-report check makes an honest peer fetch from the Byzantine peer, which answers
/// with a corrupt value.
const BLOCK_KEY: u8 = KEY_SPACE + 3;

/// Key every honest producer holds after the heal, which the error-retry check makes an honest
/// peer fetch first from the Byzantine peer alone, which answers `Error`.
const ERROR_KEY: u8 = KEY_SPACE + 4;

/// Attempts of an error-retry fetch, each within `ft + rd`, that the check waits through for a
/// request to the honest target. The resolver samples peers with replacement, so it may keep
/// picking the Byzantine peer; after this wait the check cancels the fetch without judging its
/// resolution.
const ERROR_PICKS: u32 = 64;

/// First isolation-challenge key: the Byzantine peer requests `CHALLENGE_BASE + incarnation`
/// from an incarnation of an honest peer that blocked it, and no other peer requests it.
const CHALLENGE_BASE: u8 = 240;

/// Incarnations a peer runs at most in any run: the start, one per fault and one at the heal.
const MAX_INCARNATIONS: u32 = hosts::MAX_FAULTS as u32 + 2;

// The fetched keys, the reserved keys and the challenge keys never overlap, and every
// incarnation has a challenge key.
const _: () = {
    assert!(HELD_KEYS <= KEY_SPACE);
    assert!(PROBE_KEY >= KEY_SPACE && UNBLOCK_KEY > PROBE_KEY);
    assert!(BLOCKED_KEY > UNBLOCK_KEY && BLOCK_KEY > BLOCKED_KEY);
    assert!(ERROR_KEY > BLOCK_KEY && CHALLENGE_BASE > ERROR_KEY);
    assert!(CHALLENGE_BASE as u32 + MAX_INCARNATIONS - 1 <= u8::MAX as u32);
};

/// Shortest ground truth, in bytes.
const MIN_VALUE: usize = 16;

/// Longest ground truth, in bytes.
pub const MAX_VALUE: usize = 256;

/// Longest broadcast body, in bytes.
const MAX_BODY: usize = 512;

/// Body of a probe or challenge message, in bytes.
const PROBE_BODY: usize = 16;

/// Most bytes a malformed frame adds to a valid one.
const MAX_MALFORMED: usize = 64;

/// Most rounds of a burst.
const MAX_BURST: u8 = 16;

/// Most requests of one Byzantine flood.
const MAX_FLOOD: u8 = 8;

/// Requests of each honest peer the Byzantine peer remembers.
const MAX_PENDING_REQUESTS: usize = 16;

/// Longest sleep operation, in milliseconds.
const MAX_SLEEP_MS: u16 = 500;

/// Most random bytes a raw connection writes.
const MAX_GARBAGE: usize = 256;

/// Time a raw connection waits to connect or write.
const GARBAGE_WAIT: Duration = Duration::from_secs(1);

/// Time a `get` waits for the engine's answer.
const GET_WAIT: Duration = Duration::from_secs(1);

/// Socket read and write timeout of the runtime.
const READ_WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Time after a reported block before the isolation cut-off.
pub const ISOLATION_GRACE: Duration = Duration::from_secs(1);

/// Time the harness waits after sending isolation challenges.
pub const CHALLENGE_WAIT: Duration = Duration::from_secs(1);

/// Longest time between two readings of the always-on oracles while the harness waits.
const CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// Attempts each recovery bound allows: two and one to spare.
pub const RECOVERY_ATTEMPTS: u32 = 3;

/// Time for a channel's quota to refill its burst after the queues drain: the burst of a
/// per-second quota refills in one second.
pub const QUIET_MARGIN: Duration = Duration::from_secs(1);

/// Time an engine and its network take to act on one frame when nothing else is queued: decoding
/// the frame or judging its value, then reporting the block.
pub const BLOCK_MARGIN: Duration = Duration::from_secs(1);

/// Longest time between two readings of the blocked sets while the block-report check waits,
/// well below the short `block_duration`.
const BLOCK_TICK: Duration = Duration::from_millis(50);

/// Time the networks take to bind their listeners before the first operation.
const STARTUP: Duration = Duration::from_millis(100);

const NAMESPACE: &[u8] = b"_COMMONWARE_P2P_FUZZ_AUTHENTICATED_APPS";

/// An action of the Byzantine peer towards one honest peer.
#[derive(Clone, Copy, Debug, Arbitrary)]
pub enum ByzantineAction {
    /// Answer every remembered request of the honest peer with a corrupt value, or send one
    /// unsolicited corrupt answer when there is none.
    CorruptResponse,
    /// Answer every remembered request of the honest peer with `Error`.
    ErrorReply,
    /// Send a channel-0 frame that does not decode.
    MalformedResolver { size: u8 },
    /// Send a channel-1 frame that does not decode.
    MalformedBroadcast { size: u8 },
    /// Broadcast a valid message: a fresh one, or with `duplicate` a copy of an honest one.
    Broadcast { duplicate: bool, body: u16 },
    /// Send up to `MAX_FLOOD` requests for random keys or, with `repeat`, the same request again
    /// and again.
    Requests { count: u8, repeat: bool },
    /// Dial the honest peer's listener from the Byzantine peer's machine and write random bytes
    /// without a handshake. With `hold`, keep the connection open until the heal.
    Garbage { size: u16, hold: bool },
}

/// Operations of the target. `peer` bytes index the honest peers, keys are taken modulo
/// `KEY_SPACE`, and other peer bytes are taken modulo the peer count.
#[derive(Clone, Debug, Arbitrary)]
pub enum Operation {
    /// Fetch a key.
    ResolverFetch { peer: u8, key: u8 },
    /// Fetch a key from the peers whose bit is set in `targets` (the next peer when none is).
    ResolverFetchTargeted { peer: u8, key: u8, targets: u8 },
    /// Cancel every fetch of a key.
    ResolverCancel { peer: u8, key: u8 },
    /// Keep only the fetches whose subscriber is `rem` modulo `modulus`.
    ResolverRetain { peer: u8, modulus: u8, rem: u8 },
    /// Cancel every fetch.
    ResolverClear { peer: u8 },
    /// Add a key to the peer's producer.
    PublishKey { peer: u8, key: u8 },
    /// Broadcast a fresh message, or with `duplicate` an earlier one, to some of the other peers.
    BroadcastSend {
        peer: u8,
        recipients: u8,
        body: u16,
        duplicate: bool,
    },
    /// Subscribe to an earlier message.
    BroadcastSubscribe { peer: u8, message: u8 },
    /// Get an earlier message from the peer's cache.
    BroadcastGet { peer: u8, message: u8 },
    /// Fire one to `MAX_BURST` rounds of one fetch and one broadcast to every peer.
    Burst { peer: u8, count: u8 },
    /// Every running peer tracks a fresh peer set that keeps only the peers whose bit is set in
    /// `mask`, and itself.
    UpdatePeerSet { mask: u8 },
    /// The Byzantine peer acts towards an honest peer.
    Byzantine { target: u8, action: ByzantineAction },
    /// Wait up to `MAX_SLEEP_MS` milliseconds.
    Sleep { ms: u16 },
}

/// Input of the target.
#[derive(Debug)]
pub struct FuzzInput {
    /// Seed of the runtime.
    pub seed: u64,
    /// In the range `[MIN_PEERS, MAX_PEERS]`; peer `peers / 2` is Byzantine.
    pub peers: u8,
    /// Index into `MAILBOX_SIZES`.
    pub mailbox: u8,
    /// Index into `SOCKET_BUFFERS`.
    pub buffer: u8,
    /// The honest peer, by index among the honest peers, whose quota is `SLOW_QUOTA`. Decoded
    /// from one byte: an even byte is none, an odd byte `n` is index `n / 2`.
    pub slow: Option<u8>,
    /// Bit 0: resolver request priority. Bit 1: resolver response priority. Bit 2: broadcast
    /// priority.
    pub priorities: u8,
    /// Index into `DEQUE_SIZES`.
    pub deque: u8,
    /// Index into `BLOCK_DURATIONS`.
    pub block: u8,
    /// Index into `FETCH_TIMEOUTS`.
    pub fetch_timeout: u8,
    /// Index into `RETRY_DELAYS`.
    pub retry_delay: u8,
    /// Delay of every honest producer, in milliseconds, at most `MAX_PRODUCER_DELAY_MS`.
    pub producer_delay: u8,
    /// Length is in the range `[1, MAX_OPERATIONS]`.
    pub operations: Vec<Operation>,
    /// The faults of the run, drawn from the input as in the `lookup_hosts` target.
    pub plan: FaultPlan,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let plan = FaultPlan::draw(u.peek_bytes(u.len()).unwrap_or_default());
        let seed = u.arbitrary()?;
        let peers = u.int_in_range(MIN_PEERS as u8..=MAX_PEERS as u8)?;
        let mailbox = u.choose_index(MAILBOX_SIZES.len())? as u8;
        let buffer = u.choose_index(SOCKET_BUFFERS.len())? as u8;
        let slow = match u.arbitrary::<u8>()? {
            byte if byte % 2 == 0 => None,
            byte => Some(byte / 2),
        };
        let priorities = u.arbitrary()?;
        let deque = u.choose_index(DEQUE_SIZES.len())? as u8;
        let block = u.choose_index(BLOCK_DURATIONS.len())? as u8;
        let fetch_timeout = u.choose_index(FETCH_TIMEOUTS.len())? as u8;
        let retry_delay = u.choose_index(RETRY_DELAYS.len())? as u8;
        let producer_delay = u.int_in_range(0..=MAX_PRODUCER_DELAY_MS)?;
        let count = u.int_in_range(1..=MAX_OPERATIONS)?;
        let operations = (0..count)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()?;
        Ok(Self {
            seed,
            peers,
            mailbox,
            buffer,
            slow,
            priorities,
            deque,
            block,
            fetch_timeout,
            retry_delay,
            producer_delay,
            operations,
            plan,
        })
    }
}

impl FuzzInput {
    fn block_duration(&self) -> Duration {
        BLOCK_DURATIONS[self.block as usize % BLOCK_DURATIONS.len()]
    }

    fn short_block(&self) -> bool {
        self.block as usize % BLOCK_DURATIONS.len() == SHORT_BLOCK
    }

    fn fetch_timeout(&self) -> Duration {
        FETCH_TIMEOUTS[self.fetch_timeout as usize % FETCH_TIMEOUTS.len()]
    }

    fn retry_delay(&self) -> Duration {
        RETRY_DELAYS[self.retry_delay as usize % RETRY_DELAYS.len()]
    }

    fn producer_delay(&self) -> Duration {
        Duration::from_millis(u64::from(self.producer_delay % (MAX_PRODUCER_DELAY_MS + 1)))
    }
}

/// The value of `key` every honest producer serves: `MIN_VALUE` to `MAX_VALUE` bytes.
fn ground_truth(key: u8) -> Bytes {
    let len = MIN_VALUE + (key as usize * 7) % (MAX_VALUE - MIN_VALUE + 1);
    (0..len)
        .map(|index| (index as u8).wrapping_mul(31) ^ key)
        .collect::<Vec<_>>()
        .into()
}

/// The ground truth of `key` with one byte changed, chosen by `salt`.
fn corrupt(key: u8, salt: u8) -> Bytes {
    let mut value = ground_truth(key).to_vec();
    let index = salt as usize % value.len();
    value[index] ^= salt | 1;
    value.into()
}

/// The isolation-challenge key of incarnation `epoch` of an honest peer.
fn challenge_key(epoch: u32) -> u8 {
    CHALLENGE_BASE + u8::try_from(epoch).expect("incarnations fit the challenge keys")
}

/// Frames the Byzantine peer writes on channel 0, in the resolver's wire format: the request
/// id, a tag, then the key, the length-prefixed value or nothing.
mod frame {
    use super::*;

    const REQUEST: u8 = 0;
    const RESPONSE: u8 = 1;
    const ERROR: u8 = 2;

    pub(super) fn request(id: u64, key: u8) -> Vec<u8> {
        let mut frame = Vec::new();
        id.write(&mut frame);
        REQUEST.write(&mut frame);
        key.write(&mut frame);
        frame
    }

    pub(super) fn response(id: u64, value: &Bytes) -> Vec<u8> {
        let mut frame = Vec::new();
        id.write(&mut frame);
        RESPONSE.write(&mut frame);
        value.write(&mut frame);
        frame
    }

    pub(super) fn error(id: u64) -> Vec<u8> {
        let mut frame = Vec::new();
        id.write(&mut frame);
        ERROR.write(&mut frame);
        frame
    }

    /// A frame with an unknown tag.
    pub(super) fn unknown(id: u64, tag: u8) -> Vec<u8> {
        let mut frame = Vec::new();
        id.write(&mut frame);
        (ERROR + 1)
            .saturating_add(tag % (u8::MAX - ERROR))
            .write(&mut frame);
        frame
    }

    /// The id and key of a request frame, or `None` for any other frame.
    pub(super) fn parse_request(mut message: IoBuf) -> Option<(u64, u8)> {
        let id = u64::read(&mut message).ok()?;
        let tag = u8::read(&mut message).ok()?;
        let key = u8::read(&mut message).ok()?;
        (tag == REQUEST && message.is_empty()).then_some((id, key))
    }
}

/// The message of the buffered engine.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Note {
    sender: u8,
    sequence: u32,
    body: Vec<u8>,
}

impl Write for Note {
    fn write(&self, buf: &mut impl BufMut) {
        self.sender.write(buf);
        self.sequence.write(buf);
        self.body.write(buf);
    }
}

impl EncodeSize for Note {
    fn encode_size(&self) -> usize {
        self.sender.encode_size() + self.sequence.encode_size() + self.body.encode_size()
    }
}

impl Read for Note {
    type Cfg = RangeCfg<usize>;

    fn read_cfg(buf: &mut impl Buf, range: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        let sender = u8::read(buf)?;
        let sequence = u32::read(buf)?;
        let body = Vec::<u8>::read_range(buf, *range)?;
        Ok(Self {
            sender,
            sequence,
            body,
        })
    }
}

impl Digestible for Note {
    type Digest = sha256::Digest;

    fn digest(&self) -> Self::Digest {
        Sha256::hash(&[&self.encode()])
    }
}

/// The largest payload any peer sends: a resolver frame of `MAX_VALUE` bytes, or a broadcast
/// message of `MAX_BODY` bytes with a malformed tail.
fn max_message_size() -> u32 {
    let note = Note {
        sender: 0,
        sequence: 0,
        body: vec![0; MAX_BODY],
    };
    commonware_p2p::max_message_size([
        resolver::max_message_size::<u8>(MAX_VALUE),
        resolver::REQUEST_OVERHEAD + 1 + MAX_MALFORMED,
        note.encode_size() + MAX_MALFORMED,
    ])
}

/// A delivery the consumer received.
struct Delivered {
    peer: PeerId,
    epoch: u32,
    key: u8,
    subscribers: Vec<u64>,
    value: Bytes,
    outcome: bool,
    /// When the consumer received the value.
    stamp: Stamp,
}

/// A request an honest producer received.
struct Produced {
    peer: PeerId,
    epoch: u32,
    key: u8,
    at: SystemTime,
}

/// A resolver request an honest peer's resolver handed its sender for the Byzantine peer.
struct Requested {
    peer: PeerId,
    epoch: u32,
}

/// When an event the error-retry check judges happened: its clock time and its place among all
/// stamped events, which orders events of the same clock time. Each stamp is taken in the task
/// that causes the event, right after it, without yielding, on the single-threaded runtime.
#[derive(Clone, Copy, Debug)]
struct Stamp {
    at: SystemTime,
    seq: u64,
}

/// A request for [ERROR_KEY] that the watched honest peer's sender accepted.
#[derive(Clone, Copy, Debug)]
struct ErrorRequest {
    to: PeerId,
    id: u64,
    stamp: Stamp,
}

/// What the applications record for the harness.
#[derive(Default)]
struct Records {
    delivered: Vec<Delivered>,
    produced: Vec<Produced>,
    /// Resolver requests for the Byzantine peer since the last check, whether or not the network
    /// accepted them.
    requests: Vec<Requested>,
    /// The honest peer whose requests for [ERROR_KEY] the senders record, while the error-retry
    /// check judges its fetch.
    error_watch: Option<PeerId>,
    /// Requests for [ERROR_KEY] of `error_watch` since the last read, in send order.
    error_requests: Vec<ErrorRequest>,
    /// The request of `error_watch` that the Byzantine peer answered with an `Error` its sender
    /// accepted, and when.
    error_answer: Option<(u64, Stamp)>,
    /// Events stamped so far, the next [Stamp::seq].
    stamps: u64,
    /// Messages each `(sender, recipient)` pair's senders accepted, on both channels.
    accepted: BTreeMap<(PeerId, PeerId), usize>,
    /// The consumer accepts corrupt values (a planted fault).
    accept_corrupt: bool,
    /// The consumer rejects the next ground truth (a planted fault).
    reject_valid: bool,
    /// The producers serve corrupt values (a planted fault).
    corrupt_produce: bool,
    /// The consumer records deliveries of [ERROR_KEY] this much later than they happen (a
    /// planted fault).
    late_error_delivery: Option<Duration>,
    /// The honest senders drop every request for [ERROR_KEY] to the Byzantine peer (a planted
    /// fault).
    unsent_error_request: bool,
    /// The honest senders drop every request for [ERROR_KEY] of `error_watch` once the Byzantine
    /// sender accepted the `Error` (a planted fault).
    refused_retry: bool,
}

impl Records {
    /// Stamps an event that happened at `at`.
    fn stamp(&mut self, at: SystemTime) -> Stamp {
        let seq = self.stamps;
        self.stamps += 1;
        Stamp { at, seq }
    }
}

type Shared = Arc<Mutex<Records>>;

/// The consumer of an honest peer's resolver: it accepts exactly the ground truth.
#[derive(Clone)]
struct AppConsumer {
    peer: PeerId,
    epoch: u32,
    records: Shared,
    clock: Arc<Context>,
}

impl Consumer for AppConsumer {
    type Key = u8;
    type Value = Bytes;
    type Subscriber = u64;
    type Outcome = bool;

    fn deliver(
        &mut self,
        delivery: Delivery<u8, u64>,
        value: Bytes,
    ) -> oneshot::Receiver<Self::Outcome> {
        let mut at = self.clock.current();
        let mut records = self.records.lock();
        if delivery.key == ERROR_KEY
            && let Some(late) = records.late_error_delivery
        {
            at += late;
        }
        let stamp = records.stamp(at);
        let valid = value == ground_truth(delivery.key);
        let outcome = if valid && records.reject_valid {
            records.reject_valid = false;
            false
        } else {
            valid || records.accept_corrupt
        };
        records.delivered.push(Delivered {
            peer: self.peer,
            epoch: self.epoch,
            key: delivery.key,
            subscribers: delivery
                .subscribers
                .iter()
                .map(|(subscriber, _)| *subscriber)
                .collect(),
            value,
            outcome,
            stamp,
        });
        let (sender, receiver) = oneshot::channel();
        let _ = sender.send(outcome);
        receiver
    }
}

/// The producer of an honest peer's resolver: it serves the ground truth of the keys it holds.
#[derive(Clone)]
struct AppProducer {
    peer: PeerId,
    epoch: u32,
    held: Arc<Mutex<BTreeSet<u8>>>,
    records: Shared,
    /// Context of the peer's incarnation, shared by the producer's clones.
    context: Arc<Mutex<Context>>,
    delay: Duration,
}

impl resolver::Producer for AppProducer {
    type Key = u8;

    fn produce(&mut self, key: u8) -> oneshot::Receiver<Bytes> {
        self.records.lock().produced.push(Produced {
            peer: self.peer,
            epoch: self.epoch,
            key,
            at: self.context.lock().current(),
        });
        let corrupt_produce = self.records.lock().corrupt_produce;
        let (sender, receiver) = oneshot::channel();
        if !self.held.lock().contains(&key) {
            return receiver;
        }
        let value = if corrupt_produce {
            corrupt(key, 1)
        } else {
            ground_truth(key)
        };
        if self.delay.is_zero() {
            let _ = sender.send(value);
        } else {
            let delay = self.delay;
            self.context
                .lock()
                .child("produce")
                .spawn(move |context| async move {
                    context.sleep(delay).await;
                    let _ = sender.send(value);
                });
        }
        receiver
    }
}

type PeerOracle = <Lookup as NetworkScheme>::Oracle;
type Sender = <Lookup as NetworkScheme>::Sender;
type Receiver = <Lookup as NetworkScheme>::Receiver;
type PublicKey = ed25519::PublicKey;

/// A sender that counts, per recipient, the messages its network accepted, and on the
/// resolver's channel records every request for the Byzantine peer.
#[derive(Clone)]
struct Counted {
    inner: Sender,
    channel: u64,
    from: PeerId,
    epoch: u32,
    byzantine: PeerId,
    topology: Arc<Topology>,
    records: Shared,
    clock: Arc<Context>,
}

/// A checked send of [Counted].
struct CountedCheck<'a> {
    inner: <Sender as LimitedSender>::Checked<'a>,
    channel: u64,
    from: PeerId,
    epoch: u32,
    byzantine: PeerId,
    topology: &'a Topology,
    records: &'a Shared,
    clock: &'a Context,
}

impl LimitedSender for Counted {
    type Name = PublicKey;
    type Checked<'a> = CountedCheck<'a>;

    fn check(
        &mut self,
        recipients: Recipients<PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let inner = self.inner.check(recipients)?;
        Ok(CountedCheck {
            inner,
            channel: self.channel,
            from: self.from,
            epoch: self.epoch,
            byzantine: self.byzantine,
            topology: &self.topology,
            records: &self.records,
            clock: &self.clock,
        })
    }
}

impl CheckedSender for CountedCheck<'_> {
    type Name = PublicKey;

    fn recipients(&self) -> Vec<PublicKey> {
        self.inner.recipients()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let recipients = self.inner.recipients();
        let mut message: IoBufs = message.into();
        let mut error_request = None;
        if self.channel == CHANNEL_RESOLVER {
            let byzantine = &self.topology.peers[self.byzantine as usize].public_key;
            let to_byzantine = recipients.contains(byzantine);
            let watched = self.records.lock().error_watch == Some(self.from);
            if to_byzantine || watched {
                let whole = message.coalesce();
                if let Some((id, key)) = frame::parse_request(whole.clone()) {
                    if to_byzantine {
                        let mut records = self.records.lock();
                        records.requests.push(Requested {
                            peer: self.from,
                            epoch: self.epoch,
                        });
                        if key == ERROR_KEY && records.unsent_error_request {
                            return Unreliable::Rejected;
                        }
                    }
                    if watched && key == ERROR_KEY {
                        let records = self.records.lock();
                        if records.refused_retry && records.error_answer.is_some() {
                            return Unreliable::Rejected;
                        }
                        error_request = Some(id);
                    }
                }
                message = whole.into();
            }
        }
        let feedback = self.inner.send(message, priority);
        if feedback.accepted() {
            let at = self.clock.current();
            let mut records = self.records.lock();
            for name in recipients {
                if let Some(&to) = self.topology.pk_to_id.get(&name) {
                    *records.accepted.entry((self.from, to)).or_default() += 1;
                    if let Some(id) = error_request {
                        let stamp = records.stamp(at);
                        records.error_requests.push(ErrorRequest { to, id, stamp });
                    }
                }
            }
        }
        feedback
    }
}

/// The blocker an honest peer's resolver uses: the network's oracle or, with `deaf`, one whose
/// blocked-set subscription closes at once, so the resolver never learns a block (a planted
/// fault).
#[derive(Clone)]
struct AppBlocker {
    inner: PeerOracle,
    deaf: bool,
}

impl commonware_p2p::Blocker for AppBlocker {
    type Name = PublicKey;

    fn block(&mut self, peer: PublicKey) -> Feedback {
        #[allow(clippy::disallowed_methods, reason = "fuzz harness without tracing")]
        self.inner.block(peer)
    }

    fn blocked(&mut self) -> BlockedSubscription<PublicKey> {
        if self.deaf {
            let (_, receiver) = ring::channel(NZUsize!(1));
            return receiver;
        }
        self.inner.blocked()
    }
}

/// The engines of an honest peer.
struct Engines {
    resolver: Handle<()>,
    broadcast: Handle<()>,
    fetcher: resolver::Mailbox<u8, PublicKey, u64>,
    cache: buffered::Mailbox<PublicKey, Note>,
}

/// The channels of the Byzantine peer, which the harness drives.
struct Channels {
    /// Sender and receiver of channel 0, then of channel 1.
    channels: [(Sender, Receiver); 2],
    /// The latest requests (id, key) each honest peer sent.
    pending: BTreeMap<PeerId, VecDeque<(u64, u8)>>,
}

enum Apps {
    Honest(Engines),
    Byzantine(Channels),
}

/// A running network and its applications.
struct Node {
    oracle: PeerOracle,
    network: Handle<()>,
    apps: Apps,
}

/// One machine and what runs on it.
struct Machine {
    host: Host,
    /// Crashes so far: the number of the running incarnation.
    epoch: u32,
    /// When the running incarnation started.
    started: SystemTime,
    quota: Quota,
    node: Option<Node>,
    /// The blocked sets the running network reports.
    subscription: Option<BlockedSubscription<PublicKey>>,
    /// The latest blocked set the running network reported.
    blocked: Set<PublicKey>,
    /// The keys the producer holds; they survive restarts.
    held: Arc<Mutex<BTreeSet<u8>>>,
    /// Restarts on a new port so far: the machine listens on `address_after(ip, moves)`.
    moves: u16,
}

/// What a subscription watches.
#[derive(Clone, Copy)]
enum Watched {
    /// A message of the operations.
    Plain,
    /// The recovery probe of `from`.
    Probe { from: PeerId },
    /// An isolation challenge of the Byzantine peer.
    Challenge,
}

/// A pending subscription of an honest peer.
struct Watch {
    peer: PeerId,
    epoch: u32,
    digest: sha256::Digest,
    receiver: oneshot::Receiver<Digested<Note>>,
    watched: Watched,
}

/// An isolation cut-off of an honest peer's incarnation.
#[derive(Clone, Copy)]
struct Cutoff {
    epoch: u32,
    /// Effects seen from this time on are not judged: the earliest the block can expire.
    until: SystemTime,
}

/// A fetch a recovery check waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Awaited {
    Probe { peer: PeerId, from: PeerId },
    Error { peer: PeerId },
    Unblock { peer: PeerId },
    Blocked,
}

/// The fetch the error-retry check judges.
struct ErrorCheck {
    /// The honest peer that fetches [ERROR_KEY].
    peer: PeerId,
    /// The honest target the fetch gains once the Byzantine peer reads its request.
    helper: PeerId,
    /// The Byzantine peer read a request of the fetch.
    widened: bool,
    /// Id of the first request and when the Byzantine peer read it. Its answer waits until the
    /// clock moves on, so the resolver has taken the new target first.
    deferred: Option<(u64, SystemTime)>,
    /// When the consumer received the value that completed the fetch.
    resolved: Option<Stamp>,
}

/// Which isolation challenges and fetches a cut-off gets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Challenges {
    /// The isolation fetch, the channel-1 message and the channel-0 request.
    #[default]
    All,
    /// Only the channel-1 message.
    Broadcast,
    /// Only the channel-0 request.
    Request,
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
    /// Fetches the harness started.
    pub fetches: usize,
    /// Deliveries the consumers received.
    pub deliveries: usize,
    /// Deliveries the consumers accepted.
    pub accepted: usize,
    /// Deliveries of a value that is not the ground truth.
    pub corrupt: usize,
    /// Requests the honest producers received.
    pub served: usize,
    /// Broadcasts of honest peers, probes included.
    pub broadcasts: usize,
    /// Subscriptions that returned a message.
    pub resolved: usize,
    /// Gets that returned a message.
    pub found: usize,
    /// Gets that did not answer within `GET_WAIT`.
    pub get_timeouts: usize,
    /// Frames the Byzantine sender accepted, per recipient.
    pub byzantine_frames: usize,
    /// Blockable frames the Byzantine sender accepted.
    pub blockable: usize,
    /// Incarnations of honest peers that reported the Byzantine peer blocked.
    pub blocks: usize,
    /// Isolation cut-offs set.
    pub cutoffs: usize,
    /// Isolation challenges sent.
    pub challenges: usize,
    /// Fetches that honest peers that blocked the Byzantine peer targeted at it alone.
    pub isolation_fetches: usize,
    /// Honest peers the block-report check judged.
    pub block_reports: usize,
    /// Unrestricted fetches of honest peers that block the Byzantine peer, after the heal.
    pub blocked_fetches: usize,
    /// Byzantine requests that repeat an earlier request of the same flood.
    pub duplicate_requests: usize,
    /// Restarts that moved a machine to a new port.
    pub moves: usize,
    /// Raw connections that wrote their bytes.
    pub garbage: usize,
    /// Peer sets tracked by the operations.
    pub peer_sets: usize,
    /// Honest peers the unblock recovery check judged.
    pub unblock_judged: usize,
    /// Time from the heal to the end of the quiet wait.
    pub quiet: Duration,
    /// Time from the end of the broadcast probes until every resolver probe resolved.
    pub resolver_recovery: Duration,
    /// Time from the end of the quiet wait until every broadcast probe arrived.
    pub broadcast_recovery: Duration,
    /// Fetches the error-retry check judged.
    pub error_judged: usize,
    /// `Error` answers the Byzantine sender accepted for the fetches of the error-retry check.
    pub error_replies: usize,
    /// First `Error` answers whose prompt retry the error-retry check judged.
    pub error_prompt: usize,
    /// Longest time from a fetch's first request, answered with `Error`, to its next request.
    pub error_prompt_max: Duration,
    /// Error-retry fetches cancelled without a request to the honest target, after the resolver
    /// kept picking the Byzantine peer.
    pub error_unjudged: usize,
    /// Longest time from the start of a fetch of the error-retry check to its first request.
    pub error_first: Duration,
    /// Longest time from the request of an error-retry fetch to the honest target to the
    /// delivery that completed the fetch.
    pub error_helper: Duration,
    /// Longest time from the start of a fetch of the error-retry check until it resolved.
    pub error_retry: Duration,
    /// Time from the start of the unblock check until every unblock fetch resolved.
    pub unblock_recovery: Duration,
    /// Longest time from the start of the block-report check until a judged honest peer's
    /// network reported the block.
    pub block_report: Duration,
}

/// Harness-side faults that controls plant.
#[derive(Clone, Copy, Debug, Default)]
struct Plant {
    /// The consumers accept corrupt values.
    accept_corrupt: bool,
    /// The harness records no fetch.
    forget_fetches: bool,
    /// The harness records a changed copy of the first message it broadcasts.
    corrupt_copy: bool,
    /// The consumers reject the first ground truth they receive.
    reject_valid: bool,
    /// The first honest peer blocks the Byzantine peer at the start.
    block_without_cause: bool,
    /// The first honest peer's broadcast engine stops after the first operation.
    abort_broadcast: bool,
    /// The first honest peer gets an isolation cut-off without a block.
    assume_blocked: bool,
    /// The Byzantine peer stays silent after the heal.
    silent_unblock: bool,
    /// The first honest peer's links to the other honest peers blackhole before the broadcast
    /// probes.
    blackhole_before_broadcast: bool,
    /// The first honest peer's links to the other honest peers blackhole before the resolver
    /// probes.
    blackhole_before_fetches: bool,
    /// The first honest peer's links to the other honest peers blackhole before the unrestricted
    /// fetches of the honest peers that block the Byzantine peer.
    blackhole_before_blocked_fetches: bool,
    /// The block-report check sends a valid message instead of a channel-1 frame that does not
    /// decode.
    harmless_broadcast_frame: bool,
    /// The Byzantine peer answers the block-report fetches with the ground truth instead of a
    /// corrupt value.
    harmless_resolver_answer: bool,
    /// The honest resolvers never learn the blocked set.
    deaf_resolver: bool,
    /// The isolation challenges and fetches a cut-off gets.
    challenges: Challenges,
    /// The honest producers do not get [ERROR_KEY] at the heal.
    unheld_error_key: bool,
    /// The Byzantine peer answers the first request of an error-retry fetch with a corrupt value.
    corrupt_error_reply: bool,
    /// The Byzantine peer withholds its answer to the first request of an error-retry fetch,
    /// which the check still counts as an `Error` sent.
    silent_error_reply: bool,
    /// The Byzantine peer reads the first request of an error-retry fetch but does not answer
    /// it.
    unanswered_error_request: bool,
    /// The honest senders drop every request for [ERROR_KEY] to the Byzantine peer, as a resolver
    /// that never sends its targeted request would.
    unsent_error_request: bool,
    /// The consumer records deliveries of [ERROR_KEY] one fetch timeout later than they happen,
    /// as a resolver that completes a fetch after its request timed out would.
    late_error_delivery: bool,
    /// The error-retry fetch starts targeted at the honest target, so its first request does not
    /// go to the Byzantine peer.
    misdirected_error_fetch: bool,
    /// Once the Byzantine peer reads the first request of an error-retry fetch, the fetch is
    /// replaced by one targeted at the Byzantine peer, which sends a request before the `Error`;
    /// the Byzantine peer holds that `Error` for half a fetch timeout.
    early_retry: bool,
    /// Once the Byzantine peer reads the first request of an error-retry fetch, the fetch is
    /// replaced by one targeted at the honest target, which asks it before the `Error`; the
    /// Byzantine peer holds that `Error` for half a fetch timeout.
    early_helper_request: bool,
    /// The honest senders drop every request of an error-retry fetch after the Byzantine sender
    /// accepted the `Error`, so the fetch sends no retry.
    refused_retry: bool,
    /// The Byzantine peer's `Error` to the first request of an error-retry fetch names a request
    /// the fetch never sent, so the resolver drops it and retries only once the first request
    /// times out; the check counts it as the `Error` to the first request.
    stale_error_reply: bool,
    /// The Byzantine peer answers the first request of an error-retry fetch with the key's value,
    /// so the fetch resolves without an `Error` and without asking the honest target.
    valued_error_reply: bool,
    /// The honest producers serve corrupt values.
    corrupt_produce: bool,
    /// The run sleeps past its cap after the recovery checks.
    overrun: bool,
}

/// The peers of a run, their machines and the oracles' state.
struct Cluster {
    world: World,
    network: Oracle,
    topology: Arc<Topology>,
    machines: Vec<Machine>,
    records: Shared,
    faults: Faults,
    mailbox: NonZeroUsize,
    deque: usize,
    priorities: u8,
    block: Duration,
    short_block: bool,
    fetch_timeout: Duration,
    retry_delay: Duration,
    producer_delay: Duration,
    /// Index and mask of the peer set the running networks track.
    index: u64,
    mask: u8,
    /// Next subscriber id; ids are unique in a run.
    subscriber: u64,
    /// Sequence number of the next message.
    sequence: u32,
    /// For each incarnation of an honest peer, the key each subscriber it fetched was attached to.
    attached: BTreeMap<(PeerId, u32), BTreeMap<u64, u8>>,
    /// Subscribers a complete delivery retired.
    retired: BTreeSet<u64>,
    /// Messages of the operations, which later operations may pick.
    messages: Vec<Digested<Note>>,
    /// The harness's copy of every message it sent, by digest.
    copies: BTreeMap<sha256::Digest, Note>,
    corrupted: bool,
    watches: Vec<Watch>,
    /// Honest peers for which the Byzantine sender accepted a blockable frame.
    cause: BTreeSet<PeerId>,
    /// `(recipient, key, value)` of every corrupt value the Byzantine sender accepted.
    corrupt_sent: BTreeSet<(PeerId, u8, Bytes)>,
    /// Incarnations of honest peers whose report of the Byzantine peer's block waits for its
    /// isolation cut-off.
    reported: VecDeque<(PeerId, u32)>,
    cutoffs: BTreeMap<PeerId, Cutoff>,
    /// Incarnations that reported the Byzantine peer blocked.
    blockers: BTreeSet<(PeerId, u32)>,
    /// Fetches the recovery checks wait for, by subscriber.
    awaiting: BTreeMap<u64, Awaited>,
    /// `(sender, recipient)` pairs of broadcast probes not received yet.
    probes: BTreeSet<(PeerId, PeerId)>,
    /// The Byzantine peer answers requests honestly.
    honest_mode: bool,
    /// The fetch the error-retry check judges, while it runs.
    error_check: Option<ErrorCheck>,
    held_open: Vec<(
        commonware_runtime::SinkOf<Context>,
        commonware_runtime::StreamOf<Context>,
    )>,
    report: Report,
    plant: Plant,
}

impl Cluster {
    async fn new(mut world: World, input: &FuzzInput, plant: Plant) -> Self {
        let network = world.network();
        let peers = input.peers as usize;
        let byzantine = peers / 2;
        let honest: Vec<_> = (0..peers).filter(|&id| id != byzantine).collect();
        let slow = input.slow.map(|slow| honest[slow as usize % honest.len()]);
        let mut infos = Vec::new();
        let mut pk_to_id = std::collections::HashMap::new();
        let mut machines = Vec::new();
        for id in 0..peers {
            let signer = ed25519::PrivateKey::from_seed(world.random());
            let public_key = signer.public_key();
            pk_to_id.insert(public_key.clone(), id as PeerId);
            infos.push(PeerInfo {
                signer,
                public_key,
                address: address_after(host_ip(id), 0),
            });
            let rate = if slow == Some(id) { SLOW_QUOTA } else { QUOTA };
            let held =
                honest
                    .iter()
                    .position(|&peer| peer == id)
                    .map_or_else(BTreeSet::new, |position| {
                        (0..HELD_KEYS)
                            .filter(|&key| key as usize % honest.len() != position)
                            .collect()
                    });
            machines.push(Machine {
                host: world.host(host_ip(id)),
                epoch: 0,
                started: SystemTime::UNIX_EPOCH,
                quota: Quota::per_second(NZU32!(rate)),
                node: None,
                subscription: None,
                blocked: Set::default(),
                held: Arc::new(Mutex::new(held)),
                moves: 0,
            });
        }
        let topology = Arc::new(Topology {
            peers: infos,
            base_port: BASE_PORT,
            tracked_peer_sets: TRACKED_SETS,
            pk_to_id,
        });
        let mailbox = MAILBOX_SIZES[input.mailbox as usize % MAILBOX_SIZES.len()];
        let records = Shared::default();
        {
            let mut records = records.lock();
            records.accept_corrupt = plant.accept_corrupt;
            records.reject_valid = plant.reject_valid;
            records.corrupt_produce = plant.corrupt_produce;
            records.late_error_delivery = plant.late_error_delivery.then(|| input.fetch_timeout());
            records.unsent_error_request = plant.unsent_error_request;
            records.refused_retry = plant.refused_retry;
        }
        let mut cluster = Self {
            world,
            network,
            topology,
            machines,
            records,
            faults: Faults::default(),
            mailbox: NonZeroUsize::new(mailbox).expect("mailbox sizes are positive"),
            deque: DEQUE_SIZES[input.deque as usize % DEQUE_SIZES.len()],
            priorities: input.priorities,
            block: input.block_duration(),
            short_block: input.short_block(),
            fetch_timeout: input.fetch_timeout(),
            retry_delay: input.retry_delay(),
            producer_delay: input.producer_delay(),
            index: 0,
            mask: FULL_MASK,
            subscriber: 0,
            sequence: 0,
            attached: BTreeMap::new(),
            retired: BTreeSet::new(),
            messages: Vec::new(),
            copies: BTreeMap::new(),
            corrupted: false,
            watches: Vec::new(),
            cause: BTreeSet::new(),
            corrupt_sent: BTreeSet::new(),
            reported: VecDeque::new(),
            cutoffs: BTreeMap::new(),
            blockers: BTreeSet::new(),
            awaiting: BTreeMap::new(),
            probes: BTreeSet::new(),
            honest_mode: false,
            error_check: None,
            held_open: Vec::new(),
            report: Report::default(),
            plant,
        };
        for id in 0..peers {
            let context = cluster.machines[id].host.context();
            cluster.start(id, context).await;
        }
        cluster.world.sleep(STARTUP).await;
        let first = cluster.honest_peers()[0];
        if plant.block_without_cause {
            let name = cluster.name(cluster.byzantine());
            if let Some(node) = cluster.machines[first as usize].node.as_mut() {
                #[allow(clippy::disallowed_methods, reason = "fuzz harness without tracing")]
                node.oracle.block(name);
            }
        }
        if plant.assume_blocked {
            cluster.reported.push_back((first, 0));
        }
        cluster
    }

    fn peers(&self) -> usize {
        self.machines.len()
    }

    /// The Byzantine peer: the middle one.
    fn byzantine(&self) -> PeerId {
        (self.peers() / 2) as PeerId
    }

    /// Every peer but the Byzantine one, ascending.
    fn honest_peers(&self) -> Vec<PeerId> {
        (0..self.peers() as PeerId)
            .filter(|&id| id != self.byzantine())
            .collect()
    }

    /// The honest peer that `peer` indexes.
    fn honest(&self, peer: u8) -> PeerId {
        let honest = self.honest_peers();
        honest[peer as usize % honest.len()]
    }

    fn name(&self, id: PeerId) -> PublicKey {
        self.topology.peers[id as usize].public_key.clone()
    }

    fn ips(&self) -> Vec<IpAddr> {
        self.machines
            .iter()
            .map(|machine| machine.host.ip())
            .collect()
    }

    fn engines(&mut self, id: PeerId) -> Option<&mut Engines> {
        match self.machines[id as usize].node.as_mut() {
            Some(Node {
                apps: Apps::Honest(engines),
                ..
            }) => Some(engines),
            _ => None,
        }
    }

    fn channels(&mut self) -> Option<&mut Channels> {
        let byzantine = self.byzantine() as usize;
        match self.machines[byzantine].node.as_mut() {
            Some(Node {
                apps: Apps::Byzantine(channels),
                ..
            }) => Some(channels),
            _ => None,
        }
    }

    async fn start(&mut self, id: usize, context: Context) {
        let config = config(&self.topology.peers, id, self.mailbox, self.block);
        let context = context.child("peer").with_attribute("id", id);
        let (mut network, mut oracle) = lookup::Network::new(context.child("network"), config);
        register(&mut oracle, &self.topology, id, self.index, self.mask).await;
        let quota = self.machines[id].quota;
        let (resolver_sender, resolver_receiver) = network.register(CHANNEL_RESOLVER, quota);
        let (broadcast_sender, broadcast_receiver) = network.register(CHANNEL_BROADCAST, quota);
        let subscription = oracle.blocked();
        let network = network.start();
        let epoch = self.machines[id].epoch;
        let apps = if id == self.byzantine() as usize {
            Apps::Byzantine(Channels {
                channels: [
                    (resolver_sender, resolver_receiver),
                    (broadcast_sender, broadcast_receiver),
                ],
                pending: BTreeMap::new(),
            })
        } else {
            let byzantine = self.byzantine();
            let counted = |inner, channel| Counted {
                inner,
                channel,
                from: id as PeerId,
                epoch,
                byzantine,
                topology: self.topology.clone(),
                records: self.records.clone(),
                clock: Arc::new(context.child("sender")),
            };
            let public_key = self.topology.peers[id].public_key.clone();
            let consumer = AppConsumer {
                peer: id as PeerId,
                epoch,
                records: self.records.clone(),
                clock: Arc::new(context.child("consumer")),
            };
            let producer = AppProducer {
                peer: id as PeerId,
                epoch,
                held: self.machines[id].held.clone(),
                records: self.records.clone(),
                context: Arc::new(Mutex::new(context.child("producer"))),
                delay: self.producer_delay,
            };
            let (engine, fetcher) = resolver::Engine::new(
                context.child("resolver"),
                resolver::Config {
                    peer_provider: oracle.clone(),
                    blocker: AppBlocker {
                        inner: oracle.clone(),
                        deaf: self.plant.deaf_resolver,
                    },
                    consumer,
                    producer,
                    mailbox_size: self.mailbox,
                    me: Some(public_key.clone()),
                    fetch_timeout: NonZeroDuration::new(self.fetch_timeout)
                        .expect("fetch timeouts are positive"),
                    fetch_retry_delay: self.retry_delay,
                    priority_requests: self.priorities & 1 != 0,
                    priority_responses: self.priorities & 2 != 0,
                },
            );
            let resolver = engine.start((
                counted(resolver_sender, CHANNEL_RESOLVER),
                resolver_receiver,
            ));
            let (engine, cache) = buffered::Engine::<_, PublicKey, Note, _, _, _>::new(
                context.child("broadcast"),
                buffered::Config {
                    name: public_key,
                    mailbox_size: self.mailbox,
                    deque_size: self.deque,
                    priority: self.priorities & 4 != 0,
                    codec_config: RangeCfg::from(0..=MAX_BODY),
                    peer_provider: oracle.clone(),
                    blocker: oracle.clone(),
                    strategy: Sequential,
                },
            );
            let broadcast = engine.start((
                counted(broadcast_sender, CHANNEL_BROADCAST),
                broadcast_receiver,
            ));
            Apps::Honest(Engines {
                resolver,
                broadcast,
                fetcher,
                cache,
            })
        };
        let now = self.world.current();
        let machine = &mut self.machines[id];
        machine.node = Some(Node {
            oracle,
            network,
            apps,
        });
        machine.subscription = Some(subscription);
        machine.started = now;
    }

    fn crash(&mut self, id: usize) {
        if self.machines[id].node.is_none() {
            return;
        }
        self.check();
        self.reported.retain(|&(peer, _)| peer as usize != id);
        self.cutoffs.remove(&(id as PeerId));
        let machine = &mut self.machines[id];
        machine.host.crash();
        machine.node = None;
        machine.subscription = None;
        machine.blocked = Set::default();
        machine.epoch += 1;
        self.report.crashes += 1;
    }

    /// Crashes the machine of `id` if it runs and starts it again; with `move_port`, on the next
    /// port, which a fresh peer set then gives every running peer.
    async fn restart(&mut self, id: usize, move_port: bool) {
        self.crash(id);
        let context = self.machines[id].host.restart();
        if move_port {
            let machine = &mut self.machines[id];
            machine.moves += 1;
            let address = address_after(machine.host.ip(), machine.moves);
            self.topology = Arc::new(moved(&self.topology, id, address));
            self.report.moves += 1;
        }
        self.start(id, context).await;
        if move_port {
            self.track(self.mask).await;
        }
    }

    /// A fresh message from `sender` with a body of `body` random bytes, recorded by digest.
    fn note(&mut self, sender: PeerId, body: usize) -> Digested<Note> {
        let sequence = self.sequence;
        self.sequence += 1;
        let mut bytes = vec![0u8; body];
        self.world.fill(&mut bytes[..]);
        let note = Note {
            sender,
            sequence,
            body: bytes,
        };
        let digest = note.digest();
        let mut copy = note.clone();
        if self.plant.corrupt_copy && !self.corrupted {
            self.corrupted = true;
            copy.sequence = copy.sequence.wrapping_add(1);
        }
        self.copies.insert(digest, copy);
        Digested::precomputed(note, digest)
    }

    /// `count` recipients among `candidates`, chosen at random.
    fn recipients(&mut self, mut candidates: Vec<PeerId>, count: u8) -> Recipients<PublicKey> {
        candidates.shuffle(&mut self.world);
        let count = (count as usize).clamp(1, candidates.len());
        if count == 1 {
            return Recipients::One(self.name(candidates[0]));
        }
        if count == self.peers() - 1 {
            return Recipients::All;
        }
        Recipients::Some(
            candidates[..count]
                .iter()
                .map(|&id| self.name(id))
                .collect(),
        )
    }

    /// Starts a fetch of `key` at `peer`, targeted at `targets` if given. Returns the fetch's
    /// subscriber.
    fn fetch(&mut self, peer: PeerId, key: u8, targets: Option<Vec<PeerId>>) -> Option<u64> {
        let targets = targets.map(|targets| {
            let names: Vec<_> = targets.iter().map(|&id| self.name(id)).collect();
            NonEmptyVec::try_from(names).expect("targets are not empty")
        });
        let subscriber = self.subscriber;
        let epoch = self.machines[peer as usize].epoch;
        let engines = self.engines(peer)?;
        let mut fetch = Fetch::from(key);
        fetch.subscriber = subscriber;
        let _ = match targets {
            Some(targets) => engines.fetcher.fetch_targeted(fetch, targets),
            None => engines.fetcher.fetch(fetch),
        };
        self.subscriber += 1;
        if !self.plant.forget_fetches {
            self.attached
                .entry((peer, epoch))
                .or_default()
                .insert(subscriber, key);
        }
        self.report.fetches += 1;
        Some(subscriber)
    }

    fn retain(&mut self, peer: PeerId, predicate: impl Fn(&u8, &u64) -> bool + Send + 'static) {
        if let Some(engines) = self.engines(peer) {
            let _ = engines.fetcher.retain(predicate);
        }
    }

    fn broadcast(
        &mut self,
        from: PeerId,
        recipients: Recipients<PublicKey>,
        message: Digested<Note>,
    ) {
        if let Some(engines) = self.engines(from) {
            let _ = engines.cache.broadcast(recipients, message);
            self.report.broadcasts += 1;
        }
    }

    /// Subscribes `peer` to `digest`.
    fn subscribe(&mut self, peer: PeerId, digest: sha256::Digest, watched: Watched) {
        let epoch = self.machines[peer as usize].epoch;
        if let Some(engines) = self.engines(peer) {
            let receiver = engines.cache.subscribe(digest);
            self.watches.push(Watch {
                peer,
                epoch,
                digest,
                receiver,
                watched,
            });
        }
    }

    /// Sends `frame` from the Byzantine peer to `to` on `channel`; returns how many recipients
    /// the sender accepted it for. A blockable frame the sender accepted gives `to` a cause to
    /// block the Byzantine peer, whether or not it arrives.
    fn byzantine_send(
        &mut self,
        channel: usize,
        to: PeerId,
        frame: Vec<u8>,
        blockable: bool,
    ) -> usize {
        let name = self.name(to);
        let byzantine = self.byzantine();
        let Some(channels) = self.channels() else {
            return 0;
        };
        let accepted =
            channels.channels[channel]
                .0
                .send(Recipients::One(name), IoBuf::from(frame), false);
        let count = accepted.len();
        if blockable && count > 0 {
            self.cause.insert(to);
            self.report.blockable += 1;
        }
        *self
            .records
            .lock()
            .accepted
            .entry((byzantine, to))
            .or_default() += count;
        self.report.byzantine_frames += count;
        count
    }

    /// Answers request `id` of `to` for `key` with a corrupt value, and records the value if the
    /// Byzantine sender accepted it.
    fn send_corrupt(&mut self, to: PeerId, id: u64, key: u8) {
        let value = corrupt(key, self.world.random());
        if self.byzantine_send(0, to, frame::response(id, &value), true) > 0 {
            self.corrupt_sent.insert((to, key, value));
        }
    }

    /// Handles what the Byzantine peer read on `channel`: requests are remembered, or answered
    /// honestly after the heal.
    fn on_byzantine(&mut self, channel: usize, sender: PublicKey, message: IoBuf) {
        if channel != 0 {
            return;
        }
        let Some(&from) = self.topology.pk_to_id.get(&sender) else {
            return;
        };
        let Some((id, key)) = frame::parse_request(message) else {
            return;
        };
        if self.honest_mode {
            if self.plant.silent_unblock {
                return;
            }
            let frame = if key == UNBLOCK_KEY {
                frame::response(id, &ground_truth(key))
            } else {
                frame::error(id)
            };
            self.byzantine_send(0, from, frame, false);
            return;
        }
        if key == BLOCK_KEY {
            if self.plant.harmless_resolver_answer {
                self.byzantine_send(0, from, frame::response(id, &ground_truth(key)), false);
            } else {
                self.send_corrupt(from, id, key);
            }
            return;
        }
        if key == ERROR_KEY {
            self.on_error_request(from, id);
            return;
        }
        let Some(channels) = self.channels() else {
            return;
        };
        let pending = channels.pending.entry(from).or_default();
        if pending.len() == MAX_PENDING_REQUESTS {
            pending.pop_front();
        }
        pending.push_back((id, key));
    }

    /// Answers a request for [ERROR_KEY] with `Error`. The first request of the fetch the
    /// error-retry check judges first gives the fetch its honest target, and its answer waits
    /// [ERROR_DEFER], so the resolver has the target before the answer arrives.
    fn on_error_request(&mut self, from: PeerId, id: u64) {
        let Some(check) = self.error_check.as_mut().filter(|check| check.peer == from) else {
            self.byzantine_send(0, from, frame::error(id), false);
            return;
        };
        if check.widened {
            let _ = self.answer_error(from, id);
            return;
        }
        check.widened = true;
        check.deferred = Some((id, self.world.current()));
        let helper = check.helper;
        let early = if self.plant.early_retry {
            Some(self.byzantine())
        } else {
            self.plant.early_helper_request.then_some(helper)
        };
        if let Some(target) = early {
            self.retain(from, |key, _| *key != ERROR_KEY);
            let _ = self.fetch(from, ERROR_KEY, Some(vec![target]));
            return;
        }
        let _ = self.fetch(from, ERROR_KEY, Some(vec![helper]));
    }

    /// Answers request `id` of the judged error-retry fetch with `Error`. Returns whether the
    /// Byzantine sender accepted the answer.
    fn answer_error(&mut self, peer: PeerId, id: u64) -> bool {
        let count = self.byzantine_send(0, peer, frame::error(id), false);
        self.report.error_replies += count;
        count > 0
    }

    /// Sends the deferred answer to the first request of the judged error-retry fetch once the
    /// clock moved on from the read, and records its stamp, `T_err`, if the Byzantine sender
    /// accepted it.
    fn answer_deferred(&mut self) {
        let now = self.world.current();
        let hold = self.early_hold();
        let Some(check) = self.error_check.as_mut() else {
            return;
        };
        let Some((id, _)) = check
            .deferred
            .filter(|&(_, read)| now > read && now >= read + hold)
        else {
            return;
        };
        check.deferred = None;
        let peer = check.peer;
        let answered = if self.plant.unanswered_error_request {
            false
        } else if self.plant.corrupt_error_reply {
            self.send_corrupt(peer, id, ERROR_KEY);
            false
        } else if self.plant.silent_error_reply {
            true
        } else if self.plant.valued_error_reply {
            let value = ground_truth(ERROR_KEY);
            self.byzantine_send(0, peer, frame::response(id, &value), false);
            false
        } else if self.plant.stale_error_reply {
            self.answer_error(peer, !id)
        } else {
            self.answer_error(peer, id)
        };
        if answered {
            let mut records = self.records.lock();
            let stamp = records.stamp(now);
            records.error_answer = Some((id, stamp));
        }
    }

    /// When the deferred answer of the error-retry check is due: one [ERROR_DEFER] after the read,
    /// or later under the early-request plants.
    fn deferred_due(&self) -> Option<SystemTime> {
        let (_, read) = self.error_check.as_ref()?.deferred?;
        Some(read + ERROR_DEFER.max(self.early_hold()))
    }

    /// How long the Byzantine peer holds its answer to the first request of an error-retry fetch
    /// after the read under the early-request plants: half a fetch timeout, so the replacing
    /// fetch's request leaves before the answer and the first request cannot time out first.
    fn early_hold(&self) -> Duration {
        if self.plant.early_retry || self.plant.early_helper_request {
            self.fetch_timeout / 2
        } else {
            Duration::ZERO
        }
    }

    /// Reads every message waiting at the Byzantine peer's channels.
    fn drain_byzantine(&mut self) {
        loop {
            let Some(channels) = self.channels() else {
                return;
            };
            let mut read = Vec::new();
            for (channel, (_, receiver)) in channels.channels.iter_mut().enumerate() {
                match receiver.recv().now_or_never() {
                    None => {}
                    Some(Ok((sender, message))) => read.push((channel, sender, message)),
                    Some(Err(err)) => panic!(
                        "ACTOR_LIVENESS violated: channel {channel} of the Byzantine peer closed: \
                         {err}"
                    ),
                }
            }
            if read.is_empty() {
                return;
            }
            for (channel, sender, message) in read {
                self.on_byzantine(channel, sender, message);
            }
        }
    }

    /// Runs every always-on oracle.
    fn check(&mut self) {
        self.check_live();
        self.check_deliveries();
        self.check_blocks();
        self.check_produced();
        self.check_watches();
        self.check_requests();
    }

    /// The `ACTOR_LIVENESS` oracle over every running machine.
    fn check_live(&mut self) {
        let mut cx = TaskContext::from_waker(Waker::noop());
        for (id, machine) in self.machines.iter_mut().enumerate() {
            let Some(node) = machine.node.as_mut() else {
                continue;
            };
            assert!(
                node.network.poll_sync(&mut cx).is_pending(),
                "ACTOR_LIVENESS violated: the network of peer {id} stopped"
            );
            if let Apps::Honest(engines) = &mut node.apps {
                assert!(
                    engines.resolver.poll_sync(&mut cx).is_pending(),
                    "ACTOR_LIVENESS violated: the resolver of peer {id} stopped"
                );
                assert!(
                    engines.broadcast.poll_sync(&mut cx).is_pending(),
                    "ACTOR_LIVENESS violated: the broadcast engine of peer {id} stopped"
                );
            }
        }
    }

    /// Reads the latest blocked set of `id`'s network.
    fn refresh(&mut self, id: usize) {
        let machine = &mut self.machines[id];
        let Some(subscription) = machine.subscription.as_mut() else {
            return;
        };
        while let Ok(blocked) = subscription.try_recv() {
            machine.blocked = blocked;
        }
    }

    /// The `BLOCK_NO_HONEST` and `BLOCK_CAUSE` oracles over every running peer. Queues the first
    /// report of each incarnation's block of the Byzantine peer for its isolation cut-off.
    fn check_blocks(&mut self) {
        let byzantine = self.byzantine();
        let now = self.world.current();
        for id in 0..self.peers() {
            self.refresh(id);
            let machine = &self.machines[id];
            let id = id as PeerId;
            let mut blocks_byzantine = false;
            for name in machine.blocked.iter() {
                let Some(&blocked) = self.topology.pk_to_id.get(name) else {
                    panic!("BLOCK_CAUSE violated: peer {id} blocks unknown peer {name:?}");
                };
                assert!(
                    id != byzantine,
                    "BLOCK_CAUSE violated: the Byzantine peer's network blocks peer {blocked}, \
                     which its application never asked for"
                );
                assert!(
                    blocked == byzantine,
                    "BLOCK_NO_HONEST violated: honest peer {blocked} is blocked by peer {id}"
                );
                assert!(
                    self.cause.contains(&id),
                    "BLOCK_CAUSE violated: peer {id} blocks the Byzantine peer, which never sent \
                     it a frame that does not decode or a corrupt value"
                );
                blocks_byzantine = true;
            }
            if !blocks_byzantine {
                continue;
            }
            let epoch = machine.epoch;
            let started = machine.started;
            if self.blockers.insert((id, epoch)) {
                self.report.blocks += 1;
                if !self.short_block && now < started + self.block {
                    self.reported.push_back((id, epoch));
                }
            }
        }
    }

    /// The `RESOLVER_INTEGRITY` oracle over the deliveries since the last check. Marks the
    /// fetches of the recovery checks that resolved.
    fn check_deliveries(&mut self) {
        let delivered = mem::take(&mut self.records.lock().delivered);
        for delivery in delivered {
            self.report.deliveries += 1;
            let attached = self.attached.get(&(delivery.peer, delivery.epoch));
            let mut seen = BTreeSet::new();
            for subscriber in &delivery.subscribers {
                assert!(
                    seen.insert(*subscriber),
                    "RESOLVER_INTEGRITY violated: peer {} received key {} for subscriber \
                     {subscriber} twice in one delivery",
                    delivery.peer,
                    delivery.key,
                );
                let key = attached.and_then(|attached| attached.get(subscriber));
                assert!(
                    key == Some(&delivery.key),
                    "RESOLVER_INTEGRITY violated: peer {} received key {} for subscriber \
                     {subscriber}, which no fetch of its incarnation {} attached to that key",
                    delivery.peer,
                    delivery.key,
                    delivery.epoch,
                );
                assert!(
                    !self.retired.contains(subscriber),
                    "RESOLVER_INTEGRITY violated: peer {} received key {} for subscriber \
                     {subscriber}, which an earlier complete delivery retired",
                    delivery.peer,
                    delivery.key,
                );
            }
            let valid = delivery.value == ground_truth(delivery.key);
            if !valid {
                self.report.corrupt += 1;
                assert!(
                    self.corrupt_sent.contains(&(
                        delivery.peer,
                        delivery.key,
                        delivery.value.clone()
                    )),
                    "RESOLVER_INTEGRITY violated: peer {} received a value of {} bytes for key {} \
                     that is neither its ground truth nor a corrupt value the Byzantine peer sent it",
                    delivery.peer,
                    delivery.value.len(),
                    delivery.key,
                );
            }
            if !delivery.outcome {
                continue;
            }
            assert!(
                valid,
                "RESOLVER_INTEGRITY violated: peer {} accepted a value of {} bytes for key {} that \
                 is not its ground truth",
                delivery.peer,
                delivery.value.len(),
                delivery.key,
            );
            self.report.accepted += 1;
            for subscriber in delivery.subscribers {
                self.retired.insert(subscriber);
                if let Some(Awaited::Error { .. }) = self.awaiting.remove(&subscriber)
                    && let Some(check) = self.error_check.as_mut()
                {
                    check.resolved = Some(delivery.stamp);
                }
            }
        }
    }

    /// The channel-0 part of `CROSS_CHANNEL_BLOCK_ISOLATION`: a producer serves an isolation
    /// challenge only if the Byzantine peer's request reached it after the cut-off.
    fn check_produced(&mut self) {
        let produced = mem::take(&mut self.records.lock().produced);
        for request in produced {
            self.report.served += 1;
            if request.key < CHALLENGE_BASE {
                continue;
            }
            let judged = self.cutoffs.get(&request.peer).is_some_and(|cutoff| {
                cutoff.epoch == request.epoch
                    && request.key == challenge_key(cutoff.epoch)
                    && request.at < cutoff.until
            });
            assert!(
                !judged,
                "CROSS_CHANNEL_BLOCK_ISOLATION violated: peer {} served a request of the Byzantine \
                 peer sent after its block took effect",
                request.peer
            );
        }
    }

    /// The outbound part of `CROSS_CHANNEL_BLOCK_ISOLATION`: from its cut-off on, the resolver of
    /// an honest peer that blocked the Byzantine peer hands its sender no request for it.
    fn check_requests(&mut self) {
        let now = self.world.current();
        let requests = mem::take(&mut self.records.lock().requests);
        for request in requests {
            let judged = self
                .cutoffs
                .get(&request.peer)
                .is_some_and(|cutoff| cutoff.epoch == request.epoch && now < cutoff.until);
            assert!(
                !judged,
                "CROSS_CHANNEL_BLOCK_ISOLATION violated: the resolver of peer {} requested a key \
                 from the Byzantine peer after its block took effect",
                request.peer
            );
        }
    }

    /// `BROADCAST_INTEGRITY` of a message `peer` received for `digest`.
    fn verify(&self, peer: PeerId, digest: &sha256::Digest, message: &Digested<Note>) {
        assert!(
            message.inner().digest() == *digest,
            "BROADCAST_INTEGRITY violated: peer {peer} returned a message whose digest is not the \
             requested one"
        );
        assert!(
            self.copies.get(digest) == Some(message.inner()),
            "BROADCAST_INTEGRITY violated: peer {peer} returned a message that differs from the \
             one sent with its digest"
        );
    }

    /// Reads every pending subscription: `BROADCAST_INTEGRITY`, the broadcast probes, and the
    /// channel-1 part of `CROSS_CHANNEL_BLOCK_ISOLATION`.
    fn check_watches(&mut self) {
        let now = self.world.current();
        let watches = mem::take(&mut self.watches);
        for mut watch in watches {
            let message = match watch.receiver.try_recv() {
                Ok(message) => message,
                Err(TryRecvError::Empty) => {
                    self.watches.push(watch);
                    continue;
                }
                Err(TryRecvError::Closed) => continue,
            };
            self.verify(watch.peer, &watch.digest, &message);
            self.report.resolved += 1;
            match watch.watched {
                Watched::Plain => {}
                Watched::Probe { from } => {
                    self.probes.remove(&(from, watch.peer));
                }
                Watched::Challenge => {
                    let judged = self
                        .cutoffs
                        .get(&watch.peer)
                        .is_some_and(|cutoff| cutoff.epoch == watch.epoch && now < cutoff.until);
                    assert!(
                        !judged,
                        "CROSS_CHANNEL_BLOCK_ISOLATION violated: peer {} received a message the \
                         Byzantine peer sent after its block took effect",
                        watch.peer
                    );
                }
            }
        }
    }

    /// Waits until `until` while the Byzantine peer reads its channels, reading the always-on
    /// oracles at every wake and at least every [CHECK_INTERVAL].
    async fn pump(&mut self, until: SystemTime) {
        loop {
            self.answer_deferred();
            self.drain_byzantine();
            self.check();
            let now = self.world.current();
            if now >= until {
                return;
            }
            let mut wake = until.min(now + CHECK_INTERVAL);
            if let Some(due) = self.deferred_due() {
                wake = wake.min(due);
            }
            let byzantine = self.byzantine() as usize;
            let world = &self.world;
            let received = match self.machines[byzantine].node.as_mut() {
                Some(Node {
                    apps: Apps::Byzantine(channels),
                    ..
                }) => {
                    let [(_, resolver), (_, broadcast)] = &mut channels.channels;
                    commonware_macros::select! {
                        result = resolver.recv() => Some((0, result)),
                        result = broadcast.recv() => Some((1, result)),
                        _ = world.sleep_until(wake) => None,
                    }
                }
                _ => {
                    world.sleep_until(wake).await;
                    None
                }
            };
            match received {
                None => {}
                Some((channel, Ok((sender, message)))) => {
                    self.on_byzantine(channel, sender, message);
                }
                Some((channel, Err(err))) => panic!(
                    "ACTOR_LIVENESS violated: channel {channel} of the Byzantine peer closed: {err}"
                ),
            }
        }
    }

    async fn pump_for(&mut self, duration: Duration) {
        let until = self.world.current() + duration;
        self.pump(until).await;
    }

    /// Sends `peer` the isolation challenges of its cut-off, if the Byzantine machine runs.
    fn challenge(&mut self, peer: PeerId) {
        if self.channels().is_none() {
            return;
        }
        let byzantine = self.byzantine();
        let epoch = self.machines[peer as usize].epoch;
        if self.plant.challenges != Challenges::Request {
            let message = self.note(byzantine, PROBE_BODY);
            self.subscribe(peer, message.digest(), Watched::Challenge);
            self.byzantine_send(1, peer, message.inner().encode().to_vec(), false);
        }
        if self.plant.challenges != Challenges::Broadcast {
            let id = self.world.random();
            self.byzantine_send(0, peer, frame::request(id, challenge_key(epoch)), false);
        }
        self.report.challenges += 1;
    }

    /// Sets the isolation cut-off of every reported block, [ISOLATION_GRACE] after the report,
    /// makes the blocker fetch [BLOCKED_KEY] from the Byzantine peer alone, then sends the
    /// challenges and waits [CHALLENGE_WAIT].
    async fn isolate(&mut self) {
        while let Some((peer, epoch)) = self.reported.pop_front() {
            self.pump_for(ISOLATION_GRACE).await;
            let machine = &self.machines[peer as usize];
            if machine.node.is_none() || machine.epoch != epoch {
                continue;
            }
            let until = machine.started + self.block;
            // Settles what happened before the cut-off, so the oracles judge only what follows.
            self.check();
            self.cutoffs.insert(peer, Cutoff { epoch, until });
            self.report.cutoffs += 1;
            if self.plant.challenges == Challenges::All {
                let byzantine = self.byzantine();
                if self
                    .fetch(peer, BLOCKED_KEY, Some(vec![byzantine]))
                    .is_some()
                {
                    self.report.isolation_fetches += 1;
                }
            }
            self.challenge(peer);
            self.pump_for(CHALLENGE_WAIT).await;
        }
    }

    /// Sends the isolation challenges of every cut-off still judged.
    fn rechallenge(&mut self) {
        let now = self.world.current();
        let judged: Vec<_> = self
            .cutoffs
            .iter()
            .filter(|(_, cutoff)| now < cutoff.until)
            .map(|(&peer, _)| peer)
            .collect();
        for peer in judged {
            self.challenge(peer);
        }
    }

    /// Writes random bytes to `to`'s listener on a raw connection from the Byzantine peer's
    /// machine.
    async fn garbage(&mut self, to: PeerId, size: usize, hold: bool) {
        let byzantine = self.byzantine() as usize;
        if self.machines[byzantine].node.is_none() {
            return;
        }
        let context = self.machines[byzantine].host.context();
        let address = self.topology.peers[to as usize].address;
        let dial = context.dial(address);
        let connected = commonware_macros::select! {
            result = dial => result.ok(),
            _ = self.world.sleep(GARBAGE_WAIT) => None,
        };
        let Some((mut sink, stream)) = connected else {
            return;
        };
        let mut bytes = vec![0u8; size];
        self.world.fill(&mut bytes[..]);
        let written = commonware_macros::select! {
            result = sink.send(bytes) => result.is_ok(),
            _ = self.world.sleep(GARBAGE_WAIT) => false,
        };
        self.report.garbage += usize::from(written);
        if hold {
            self.held_open.push((sink, stream));
        }
    }

    async fn byzantine_action(&mut self, to: PeerId, action: ByzantineAction) {
        match action {
            ByzantineAction::CorruptResponse => {
                for (id, key) in self.take_requests(to) {
                    self.send_corrupt(to, id, key);
                }
            }
            ByzantineAction::ErrorReply => {
                for (id, _) in self.take_requests(to) {
                    self.byzantine_send(0, to, frame::error(id), false);
                }
            }
            ByzantineAction::MalformedResolver { size } => {
                let id = self.world.random();
                let mut bytes = if size % 2 == 0 {
                    frame::request(id, self.world.random())
                } else {
                    frame::unknown(id, size)
                };
                let mut tail = vec![0u8; 1 + size as usize % MAX_MALFORMED];
                self.world.fill(&mut tail[..]);
                bytes.extend_from_slice(&tail);
                self.byzantine_send(0, to, bytes, true);
            }
            ByzantineAction::MalformedBroadcast { size } => {
                let note = Note {
                    sender: self.byzantine(),
                    sequence: self.world.random(),
                    body: Vec::new(),
                };
                let mut bytes = note.encode().to_vec();
                if size % 2 == 0 {
                    bytes.truncate(size as usize / 2 % bytes.len());
                } else {
                    let mut tail = vec![0u8; 1 + size as usize % MAX_MALFORMED];
                    self.world.fill(&mut tail[..]);
                    bytes.extend_from_slice(&tail);
                }
                self.byzantine_send(1, to, bytes, true);
            }
            ByzantineAction::Broadcast { duplicate, body } => {
                let message = if duplicate && !self.messages.is_empty() {
                    self.messages[body as usize % self.messages.len()].clone()
                } else {
                    let message = self.note(self.byzantine(), body as usize % (MAX_BODY + 1));
                    self.messages.push(message.clone());
                    message
                };
                self.byzantine_send(1, to, message.inner().encode().to_vec(), false);
            }
            ByzantineAction::Requests { count, repeat } => {
                let world = &mut self.world;
                let requests = flood(count, repeat, || {
                    (world.random(), world.random::<u8>() % KEY_SPACE)
                });
                let mut sent = BTreeSet::new();
                for (id, key) in requests {
                    if !sent.insert((id, key)) {
                        self.report.duplicate_requests += 1;
                    }
                    self.byzantine_send(0, to, frame::request(id, key), false);
                }
            }
            ByzantineAction::Garbage { size, hold } => {
                self.garbage(to, size as usize % (MAX_GARBAGE + 1), hold)
                    .await;
            }
        }
    }

    /// Every request `to` sent the Byzantine peer that it remembers, or one random request when
    /// there is none.
    fn take_requests(&mut self, to: PeerId) -> Vec<(u64, u8)> {
        let requests: Vec<_> = self
            .channels()
            .and_then(|channels| channels.pending.remove(&to))
            .map(Vec::from)
            .unwrap_or_default();
        if requests.is_empty() {
            return vec![(self.world.random(), self.world.random::<u8>() % KEY_SPACE)];
        }
        requests
    }

    /// Every running network tracks a fresh peer set with `mask`.
    async fn track(&mut self, mask: u8) {
        self.index += 1;
        self.mask = mask;
        for id in 0..self.peers() {
            let (index, mask) = (self.index, self.mask);
            let topology = self.topology.clone();
            if let Some(node) = self.machines[id].node.as_mut() {
                register(&mut node.oracle, &topology, id, index, mask).await;
            }
        }
    }

    async fn operate(&mut self, operation: Operation) {
        match operation {
            Operation::ResolverFetch { peer, key } => {
                let peer = self.honest(peer);
                self.fetch(peer, key % KEY_SPACE, None);
            }
            Operation::ResolverFetchTargeted { peer, key, targets } => {
                let peer = self.honest(peer);
                let peers = self.peers() as PeerId;
                let mut chosen: Vec<_> =
                    (0..peers).filter(|&id| targets & (1 << id) != 0).collect();
                if chosen.is_empty() {
                    chosen.push((peer + 1) % peers);
                }
                self.fetch(peer, key % KEY_SPACE, Some(chosen));
            }
            Operation::ResolverCancel { peer, key } => {
                let key = key % KEY_SPACE;
                self.retain(self.honest(peer), move |fetched, _| *fetched != key);
            }
            Operation::ResolverRetain { peer, modulus, rem } => {
                let modulus = u64::from(modulus.max(1));
                let rem = u64::from(rem) % modulus;
                self.retain(self.honest(peer), move |_, subscriber| {
                    subscriber % modulus == rem
                });
            }
            Operation::ResolverClear { peer } => {
                self.retain(self.honest(peer), |_, _| false);
            }
            Operation::PublishKey { peer, key } => {
                let peer = self.honest(peer);
                self.machines[peer as usize]
                    .held
                    .lock()
                    .insert(key % KEY_SPACE);
            }
            Operation::BroadcastSend {
                peer,
                recipients,
                body,
                duplicate,
            } => {
                let peer = self.honest(peer);
                let message = if duplicate && !self.messages.is_empty() {
                    self.messages[body as usize % self.messages.len()].clone()
                } else {
                    let message = self.note(peer, body as usize % (MAX_BODY + 1));
                    self.messages.push(message.clone());
                    message
                };
                let others = (0..self.peers() as PeerId)
                    .filter(|&id| id != peer)
                    .collect();
                let recipients = self.recipients(others, recipients);
                self.broadcast(peer, recipients, message);
            }
            Operation::BroadcastSubscribe { peer, message } => {
                if self.messages.is_empty() {
                    return;
                }
                let peer = self.honest(peer);
                let digest = self.messages[message as usize % self.messages.len()].digest();
                self.subscribe(peer, digest, Watched::Plain);
            }
            Operation::BroadcastGet { peer, message } => {
                if self.messages.is_empty() {
                    return;
                }
                let peer = self.honest(peer);
                let digest = self.messages[message as usize % self.messages.len()].digest();
                let Some(engines) = self.engines(peer) else {
                    return;
                };
                let cache = engines.cache.clone();
                let result = commonware_macros::select! {
                    result = cache.get(digest) => Some(result),
                    _ = self.world.sleep(GET_WAIT) => None,
                };
                match result {
                    Some(Some(message)) => {
                        self.verify(peer, &digest, &message);
                        self.report.found += 1;
                    }
                    Some(None) => {}
                    None => self.report.get_timeouts += 1,
                }
            }
            Operation::Burst { peer, count } => {
                let peer = self.honest(peer);
                let base = self.world.random::<u8>();
                for round in 0..1 + count % MAX_BURST {
                    self.fetch(peer, base.wrapping_add(round) % KEY_SPACE, None);
                    let message = self.note(peer, PROBE_BODY);
                    self.messages.push(message.clone());
                    self.broadcast(peer, Recipients::All, message);
                }
            }
            Operation::UpdatePeerSet { mask } => {
                self.track(mask).await;
                self.report.peer_sets += 1;
            }
            Operation::Byzantine { target, action } => {
                let to = self.honest(target);
                self.byzantine_action(to, action).await;
            }
            Operation::Sleep { ms } => {
                let ms = 1 + ms % MAX_SLEEP_MS;
                self.pump_for(Duration::from_millis(u64::from(ms))).await;
            }
        }
    }

    async fn fault(&mut self, event: &hosts::FaultEvent) {
        let peers = self.peers();
        match event.fault {
            Fault::Crash { peer } => self.crash(peer as usize % peers),
            Fault::Restart { peer, new_port } => {
                self.restart(peer as usize % peers, new_port).await;
            }
            fault => {
                let ips = self.ips();
                self.faults.apply(&self.network, &ips, fault);
            }
        }
        self.report.faults += 1;
        self.pump_for(event.delay).await;
        self.isolate().await;
    }

    /// Lifts every fault, restarts every down machine and the Byzantine machine, clears every
    /// honest resolver, tracks the full sets and publishes the probe key.
    async fn heal(&mut self) {
        let ips = self.ips();
        self.faults.lift(&self.network, &ips, true);
        self.held_open.clear();
        let byzantine = self.byzantine() as usize;
        for id in 0..self.peers() {
            if self.machines[id].node.is_none() || id == byzantine {
                self.restart(id, false).await;
            }
        }
        for peer in self.honest_peers() {
            self.retain(peer, |_, _| false);
            let mut held = self.machines[peer as usize].held.lock();
            held.insert(PROBE_KEY);
            if !self.plant.unheld_error_key {
                held.insert(ERROR_KEY);
            }
        }
        for _ in 0..TRACKED_SETS.get() {
            self.track(FULL_MASK).await;
        }
    }

    /// The reconnect bound of the `lookup_hosts` target.
    fn reconnect(&self) -> Duration {
        reconnect_bound(&self.topology.peers, self.peers(), self.mailbox, self.block)
    }

    /// The end of the quiet wait after a heal at `healed`, for the messages accepted so far.
    fn quiet_end(&self, healed: SystemTime) -> SystemTime {
        let records = self.records.lock();
        let drain = self
            .machines
            .iter()
            .enumerate()
            .flat_map(|(from, _)| (0..self.peers()).map(move |to| (from, to)))
            .filter(|(from, to)| from != to)
            .map(|(from, to)| {
                let backlog = records
                    .accepted
                    .get(&(from as PeerId, to as PeerId))
                    .copied()
                    .unwrap_or_default();
                self.machines[to].quota.replenish_interval() * (backlog as u32 + 1)
            })
            .max()
            .unwrap_or_default();
        healed + self.reconnect() + READ_WRITE_TIMEOUT + drain + QUIET_MARGIN
    }

    /// Waits until every queue has drained, by the bound of the module docs.
    async fn quiet(&mut self) {
        let healed = self.world.current();
        loop {
            let until = self.quiet_end(healed);
            if self.world.current() >= until {
                break;
            }
            self.pump(until).await;
            self.isolate().await;
        }
        self.report.quiet = self
            .world
            .current()
            .duration_since(healed)
            .unwrap_or_default();
    }

    /// Blackholes the links from the first honest peer to the other honest peers.
    fn blackhole(&mut self) {
        let honest = self.honest_peers();
        let ips = self.ips();
        let peers = self.peers() as u8;
        for &to in &honest[1..] {
            let fault = Fault::OneWay {
                from: honest[0],
                to: offset(honest[0], to, peers),
                kind: OneWayKind::Blackhole,
            };
            self.faults.apply(&self.network, &ips, fault);
        }
    }

    /// Carries out the blocks reported meanwhile; returns the time it took.
    async fn isolate_timed(&mut self) -> Duration {
        let before = self.world.current();
        self.isolate().await;
        self.world
            .current()
            .duration_since(before)
            .unwrap_or_default()
    }

    /// The `BROADCAST_RECOVERY` check, run right after the quiet wait: every honest peer
    /// subscribes to every other honest peer's probe, then each honest peer broadcasts its
    /// probe to every peer, and again every [PROBE_INTERVAL] to the honest peers that have not
    /// received it.
    async fn recover_broadcast(&mut self) {
        if self.plant.blackhole_before_broadcast {
            self.blackhole();
        }
        let start = self.world.current();
        let honest = self.honest_peers();
        let mut probes = BTreeMap::new();
        for &from in &honest {
            let message = self.note(from, PROBE_BODY);
            for &to in &honest {
                if to != from {
                    self.subscribe(to, message.digest(), Watched::Probe { from });
                    self.probes.insert((from, to));
                }
            }
            probes.insert(from, message);
        }
        let bound = PROBE_INTERVAL * RECOVERY_ATTEMPTS;
        let mut spent = Duration::ZERO;
        let mut next_probe = start;
        let mut first = true;
        loop {
            self.drain_byzantine();
            self.check();
            if !self.reported.is_empty() {
                spent += self.isolate_timed().await;
                continue;
            }
            let now = self.world.current();
            let elapsed = now.duration_since(start).unwrap_or_default();
            let Some(&(from, to)) = self.probes.first() else {
                self.report.broadcast_recovery = elapsed;
                return;
            };
            assert!(
                elapsed < bound + spent,
                "BROADCAST_RECOVERY violated: peer {to} did not receive the probe of peer {from} \
                 within {bound:?} of the quiet wait"
            );
            if now >= next_probe {
                for (&from, message) in &probes {
                    if first {
                        self.broadcast(from, Recipients::All, message.clone());
                        continue;
                    }
                    let pending: Vec<_> = self
                        .probes
                        .iter()
                        .filter(|&&(sender, _)| sender == from)
                        .map(|&(_, to)| self.name(to))
                        .collect();
                    if !pending.is_empty() {
                        self.broadcast(from, Recipients::Some(pending), message.clone());
                    }
                }
                first = false;
                self.rechallenge();
                next_probe = now + PROBE_INTERVAL;
            }
            let wake = next_probe
                .min(start + spent + bound)
                .min(now + CHECK_INTERVAL);
            self.pump(wake).await;
        }
    }

    /// The `RESOLVER_RECOVERY` check, run once every broadcast probe arrived: every honest peer
    /// fetches the probe key from its successor among the honest peers.
    async fn recover_fetches(&mut self) {
        if self.plant.blackhole_before_fetches {
            self.blackhole();
        }
        let start = self.world.current();
        let honest = self.honest_peers();
        for (index, &peer) in honest.iter().enumerate() {
            let from = honest[(index + 1) % honest.len()];
            if let Some(subscriber) = self.fetch(peer, PROBE_KEY, Some(vec![from])) {
                self.awaiting
                    .insert(subscriber, Awaited::Probe { peer, from });
            }
        }
        let bound =
            (self.fetch_timeout + self.retry_delay) * RECOVERY_ATTEMPTS + MAX_PRODUCER_DELAY;
        let mut spent = Duration::ZERO;
        let mut next_probe = start + PROBE_INTERVAL;
        loop {
            self.drain_byzantine();
            self.check();
            if !self.reported.is_empty() {
                spent += self.isolate_timed().await;
                continue;
            }
            let now = self.world.current();
            let elapsed = now.duration_since(start).unwrap_or_default();
            let pending = self
                .awaiting
                .values()
                .find(|awaited| matches!(awaited, Awaited::Probe { .. }))
                .copied();
            let Some(Awaited::Probe { peer, from }) = pending else {
                self.report.resolver_recovery = elapsed;
                return;
            };
            assert!(
                elapsed < bound + spent,
                "RESOLVER_RECOVERY violated: peer {peer} did not resolve the probe key from peer \
                 {from} within {bound:?} of the broadcast probes"
            );
            if now >= next_probe {
                self.rechallenge();
                next_probe = now + PROBE_INTERVAL;
            }
            let wake = next_probe
                .min(start + spent + bound)
                .min(now + CHECK_INTERVAL);
            self.pump(wake).await;
        }
    }

    /// The `ERROR_RETRY` check, run once the resolver probes resolved. One at a time, every honest
    /// peer that does not block the Byzantine peer fetches [ERROR_KEY] from the Byzantine peer
    /// alone. Once the Byzantine peer reads the first request, the fetch gains the peer's
    /// successor among the honest peers as a target, which holds the key, and one runtime step
    /// later the Byzantine peer answers `Error`, as it answers every later request of the fetch.
    /// The check is anchored at `T_err`, the stamp at which the Byzantine sender accepted that
    /// `Error`. Judged:
    ///
    /// - the fetch sends its first request within the resolver bound of its start, to the
    ///   Byzantine peer, and the Byzantine sender accepts an `Error` for it before it could time
    ///   out;
    /// - the fetch sends no other request before `T_err`: a new target does not send a request of
    ///   an active fetch, since the resolver sends only keys waiting in its queue, and a timeout
    ///   cannot come before `T_err`;
    /// - the first request stamped after `T_err` leaves before the first request could time out,
    ///   which is also before `T_err + ft`, so a retry after a timeout does not count;
    /// - the fetch ends with the key only after a request to the successor stamped after `T_err`,
    ///   and the consumer receives the key within `ft` of that request, by the stamp the consumer
    ///   takes on the delivery;
    /// - the peer's network does not report the Byzantine peer blocked while the fetch runs and
    ///   for [BLOCK_MARGIN] after.
    ///
    /// The resolver samples peers with replacement, so a fetch that sent its prompt retry and no
    /// request to the successor within the wait of [ERROR_PICKS] attempts after its first request
    /// is cancelled, and its resolution is not judged.
    async fn retry_errors(&mut self) {
        let honest = self.honest_peers();
        let byzantine = self.byzantine();
        let ft = self.fetch_timeout;
        let first_bound = (ft + self.retry_delay) * RECOVERY_ATTEMPTS + MAX_PRODUCER_DELAY;
        let wait =
            (ft + self.retry_delay) * (ERROR_PICKS + 2 * RECOVERY_ATTEMPTS) + MAX_PRODUCER_DELAY;
        self.check();
        for (index, &peer) in honest.iter().enumerate() {
            if self.blocks_byzantine(peer) {
                continue;
            }
            let helper = honest[(index + 1) % honest.len()];
            {
                let mut records = self.records.lock();
                records.error_watch = Some(peer);
                records.error_requests.clear();
                records.error_answer = None;
            }
            let start = self.world.current();
            let target = if self.plant.misdirected_error_fetch {
                helper
            } else {
                byzantine
            };
            let Some(subscriber) = self.fetch(peer, ERROR_KEY, Some(vec![target])) else {
                self.records.lock().error_watch = None;
                continue;
            };
            self.awaiting.insert(subscriber, Awaited::Error { peer });
            self.error_check = Some(ErrorCheck {
                peer,
                helper,
                widened: false,
                deferred: None,
                resolved: None,
            });
            self.report.error_judged += 1;
            let mut sent: Vec<ErrorRequest> = Vec::new();
            let mut prompted = false;
            let mut ended = None;
            loop {
                self.drain_byzantine();
                self.check();
                assert!(
                    !self.blocks_byzantine(peer),
                    "ERROR_RETRY violated: peer {peer} blocked the Byzantine peer, which answered \
                     its fetch only with Error"
                );
                let now = self.world.current();
                let mut wake = now + CHECK_INTERVAL;
                if ended.is_none() {
                    let answer = {
                        let mut records = self.records.lock();
                        sent.append(&mut records.error_requests);
                        records.error_answer
                    };
                    let resolved = self.error_check.as_ref().and_then(|check| check.resolved);
                    if let Some(&first) = sent.first() {
                        let elapsed = first.stamp.at.duration_since(start).unwrap_or_default();
                        self.report.error_first = self.report.error_first.max(elapsed);
                        assert!(
                            first.to == byzantine,
                            "ERROR_RETRY violated: peer {peer} sent its first request for the key \
                             to peer {}, not to the Byzantine peer, its only target",
                            first.to
                        );
                        // `T_err`: the Byzantine sender accepted an `Error` for the first request.
                        let deadline = first.stamp.at + ft;
                        let answer = answer
                            .filter(|&(id, _)| id == first.id)
                            .map(|(_, stamp)| stamp);
                        let after = |request: &&ErrorRequest| {
                            answer.is_some_and(|stamp| request.stamp.seq > stamp.seq)
                        };
                        // No request but the first leaves before `T_err`, or, while there is no
                        // `Error`, before the first request could time out.
                        if let Some(early) = sent[1..].iter().find(|request| match answer {
                            Some(stamp) => request.stamp.seq < stamp.seq,
                            None => request.stamp.at < deadline,
                        }) {
                            panic!(
                                "ERROR_RETRY violated: peer {peer} sent request {} for the key to \
                                 peer {} before the Byzantine sender accepted the Error for its \
                                 first request {}",
                                early.id, early.to, first.id
                            );
                        }
                        // The Byzantine sender accepts the `Error` before the first request could
                        // time out, judged when the fetch resolved if it did.
                        let seen = resolved.map_or(now, |delivered| delivered.at.min(now));
                        assert!(
                            answer.map_or(seen, |stamp| stamp.at) < deadline,
                            "ERROR_RETRY violated: the Byzantine sender accepted no Error for the \
                             first request of peer {peer} within {ft:?} of it"
                        );
                        // The key arrives only after a request to the successor after `T_err`.
                        let asked = sent
                            .iter()
                            .filter(after)
                            .find(|request| request.to == helper);
                        let delivered = resolved.map(|delivered| {
                            let asked = asked.filter(|request| request.stamp.seq < delivered.seq);
                            let Some(asked) = asked else {
                                panic!(
                                    "ERROR_RETRY violated: peer {peer} received the key without a \
                                     request to peer {helper}, which holds it, after the Error to \
                                     its first request {}",
                                    first.id
                                );
                            };
                            (delivered, asked)
                        });
                        // The first request after `T_err` leaves before the first request could
                        // time out, which is also before `T_err + ft`.
                        let retry = sent.iter().find(after);
                        if answer.is_some() {
                            assert!(
                                retry.map_or(now, |request| request.stamp.at) < deadline,
                                "ERROR_RETRY violated: peer {peer} sent no request for the key \
                                 after the Error to its first request {} within {ft:?} of that \
                                 request",
                                first.id
                            );
                        }
                        match retry {
                            Some(retry) if !prompted => {
                                prompted = true;
                                let delay = retry
                                    .stamp
                                    .at
                                    .duration_since(first.stamp.at)
                                    .unwrap_or_default();
                                self.report.error_prompt += 1;
                                self.report.error_prompt_max =
                                    self.report.error_prompt_max.max(delay);
                            }
                            Some(_) => {}
                            None => wake = wake.min(deadline),
                        }
                        // The successor's answer arrives before its request could time out.
                        if let Some((delivered, asked)) = delivered {
                            let late = delivered
                                .at
                                .duration_since(asked.stamp.at)
                                .unwrap_or_default();
                            self.report.error_helper = self.report.error_helper.max(late);
                            assert!(
                                delivered.at < asked.stamp.at + ft,
                                "ERROR_RETRY violated: peer {peer} received the key {late:?} after \
                                 its request to peer {helper}, which holds it, not within {ft:?}"
                            );
                            let elapsed = delivered.at.duration_since(start).unwrap_or_default();
                            self.report.error_retry = self.report.error_retry.max(elapsed);
                            ended = Some(now);
                        } else if let Some(asked) = asked {
                            assert!(
                                now < asked.stamp.at + ft,
                                "ERROR_RETRY violated: peer {peer} did not resolve the key within \
                                 {ft:?} of its request to peer {helper}, which holds it"
                            );
                            wake = wake.min(asked.stamp.at + ft);
                        } else if prompted && now >= first.stamp.at + wait {
                            self.retain(peer, |key, _| *key != ERROR_KEY);
                            self.awaiting.remove(&subscriber);
                            self.report.error_unjudged += 1;
                            ended = Some(now);
                        } else {
                            wake = wake.min(first.stamp.at + wait);
                        }
                    } else {
                        assert!(
                            now < start + first_bound,
                            "ERROR_RETRY violated: peer {peer} sent no request for the key within \
                             {first_bound:?} of its fetch"
                        );
                        wake = wake.min(start + first_bound);
                    }
                }
                if let Some(at) = ended {
                    // Late requests of the fetch get a plain `Error` and no stamp.
                    self.error_check = None;
                    let mut records = self.records.lock();
                    records.error_watch = None;
                    records.error_requests.clear();
                    records.error_answer = None;
                    drop(records);
                    if now >= at + BLOCK_MARGIN {
                        break;
                    }
                    wake = wake.min(at + BLOCK_MARGIN);
                }
                self.pump(wake).await;
            }
        }
    }

    /// The `UNBLOCK_RECOVERY` check, run under the short `block_duration` once the block-report
    /// check left every honest peer blocking the Byzantine peer: every honest peer drops its fetch
    /// of [BLOCK_KEY], the Byzantine peer answers every request honestly from then on, and every
    /// honest peer fetches [UNBLOCK_KEY] from the Byzantine peer alone. The fetch waits for the
    /// block to expire and the pair to reconnect.
    async fn recover_unblock(&mut self) {
        if !self.short_block {
            return;
        }
        let honest = self.honest_peers();
        let byzantine = self.byzantine();
        for &peer in &honest {
            self.retain(peer, |key, _| *key != BLOCK_KEY);
        }
        self.honest_mode = true;
        let start = self.world.current();
        for &peer in &honest {
            if let Some(subscriber) = self.fetch(peer, UNBLOCK_KEY, Some(vec![byzantine])) {
                self.awaiting.insert(subscriber, Awaited::Unblock { peer });
                self.report.unblock_judged += 1;
            }
        }
        let bound = self.block
            + self.reconnect()
            + (self.fetch_timeout + self.retry_delay) * RECOVERY_ATTEMPTS
            + MAX_PRODUCER_DELAY;
        loop {
            self.drain_byzantine();
            self.check();
            let now = self.world.current();
            let elapsed = now.duration_since(start).unwrap_or_default();
            let pending = self
                .awaiting
                .values()
                .find(|awaited| matches!(awaited, Awaited::Unblock { .. }))
                .copied();
            let Some(Awaited::Unblock { peer }) = pending else {
                self.report.unblock_recovery = elapsed;
                return;
            };
            assert!(
                elapsed < bound,
                "UNBLOCK_RECOVERY violated: peer {peer} did not resolve the key only the \
                 Byzantine peer holds within {bound:?} of the start of the unblock check"
            );
            let wake = (start + bound).min(now + CHECK_INTERVAL);
            self.pump(wake).await;
        }
    }

    /// Whether `peer`'s network reports the Byzantine peer blocked.
    fn blocks_byzantine(&self, peer: PeerId) -> bool {
        let name = &self.topology.peers[self.byzantine() as usize].public_key;
        self.machines[peer as usize]
            .blocked
            .position(name)
            .is_some()
    }

    /// The `BLOCK_BOUND` check, run after the error-retry check. The Byzantine peer sends
    /// every honest peer that does not block it one blockable frame over the healed connection,
    /// alternately a channel-1 frame that does not decode and a corrupt answer to a fetch of
    /// [BLOCK_KEY] that the honest peer targets at it. Each honest peer's network must report the
    /// block within the time its quota admits the frame plus [BLOCK_MARGIN]. Then the blocks of
    /// the long `block_duration` get their isolation cut-offs.
    async fn bound_blocks(&mut self) {
        for id in 0..self.peers() {
            self.refresh(id);
        }
        let byzantine = self.byzantine();
        let byzantine_interval = self.machines[byzantine as usize].quota.replenish_interval();
        let targets: Vec<_> = self
            .honest_peers()
            .into_iter()
            .filter(|&peer| {
                self.machines[peer as usize].node.is_some() && !self.blocks_byzantine(peer)
            })
            .collect();
        let start = self.world.current();
        // For each judged honest peer: its bound, the channel of its blockable frame, and whether
        // the Byzantine sender has yet to accept its channel-1 frame.
        let mut pending = BTreeMap::new();
        for (index, &peer) in targets.iter().enumerate() {
            let interval = self.machines[peer as usize].quota.replenish_interval();
            let channel = if index % 2 == 0 {
                CHANNEL_BROADCAST
            } else {
                self.fetch(peer, BLOCK_KEY, Some(vec![byzantine]));
                CHANNEL_RESOLVER
            };
            let bound = block_bound(channel, self.retry_delay, byzantine_interval, interval);
            pending.insert(peer, (bound, channel, channel == CHANNEL_BROADCAST));
        }
        loop {
            let unsent: Vec<_> = pending
                .iter()
                .filter(|(_, (_, _, unsent))| *unsent)
                .map(|(&peer, _)| peer)
                .collect();
            for peer in unsent {
                let (bytes, blockable) = if self.plant.harmless_broadcast_frame {
                    (
                        self.note(byzantine, PROBE_BODY).inner().encode().to_vec(),
                        false,
                    )
                } else {
                    let mut bytes = self.note(byzantine, PROBE_BODY).inner().encode().to_vec();
                    bytes.push(0);
                    (bytes, true)
                };
                if self.byzantine_send(1, peer, bytes, blockable) > 0
                    && let Some((_, _, unsent)) = pending.get_mut(&peer)
                {
                    *unsent = false;
                }
            }
            self.drain_byzantine();
            self.check();
            let now = self.world.current();
            let elapsed = now.duration_since(start).unwrap_or_default();
            let reported: Vec<_> = pending
                .keys()
                .copied()
                .filter(|&peer| self.blocks_byzantine(peer))
                .collect();
            for peer in reported {
                pending.remove(&peer);
                self.report.block_reports += 1;
                self.report.block_report = self.report.block_report.max(elapsed);
            }
            if pending.is_empty() {
                break;
            }
            let mut deadline = now + BLOCK_TICK;
            for (&peer, &(bound, channel, unsent)) in &pending {
                let frame = if unsent {
                    "no frame the Byzantine sender accepted"
                } else if channel == CHANNEL_BROADCAST {
                    "a channel-1 frame that does not decode"
                } else {
                    "a corrupt answer to its fetch"
                };
                assert!(
                    elapsed < bound,
                    "BLOCK_BOUND violated: peer {peer} did not report the Byzantine peer blocked \
                     within {bound:?} of {frame} on a healed connection"
                );
                deadline = deadline.min(start + bound);
            }
            self.pump(deadline).await;
        }
        self.isolate().await;
    }

    /// The `RESOLVER_RECOVERY` check of the honest peers that block the Byzantine peer under the
    /// long `block_duration`, run after their isolation cut-offs: one at a time, each fetches the
    /// probe key from any peer and must resolve it within the resolver bound.
    async fn recover_blocked(&mut self) {
        if self.short_block {
            return;
        }
        if self.plant.blackhole_before_blocked_fetches {
            self.blackhole();
        }
        let blockers: Vec<_> = self
            .honest_peers()
            .into_iter()
            .filter(|&peer| self.blocks_byzantine(peer))
            .collect();
        let bound =
            (self.fetch_timeout + self.retry_delay) * RECOVERY_ATTEMPTS + MAX_PRODUCER_DELAY;
        for peer in blockers {
            let Some(subscriber) = self.fetch(peer, PROBE_KEY, None) else {
                continue;
            };
            self.awaiting.insert(subscriber, Awaited::Blocked);
            self.report.blocked_fetches += 1;
            let start = self.world.current();
            let mut spent = Duration::ZERO;
            loop {
                self.drain_byzantine();
                self.check();
                if !self.reported.is_empty() {
                    spent += self.isolate_timed().await;
                    continue;
                }
                if !self.awaiting.contains_key(&subscriber) {
                    break;
                }
                let now = self.world.current();
                let elapsed = now.duration_since(start).unwrap_or_default();
                assert!(
                    elapsed < bound + spent,
                    "RESOLVER_RECOVERY violated: peer {peer}, which blocks the Byzantine peer, did \
                     not resolve the probe key from any peer within {bound:?}"
                );
                let wake = (start + spent + bound).min(now + CHECK_INTERVAL);
                self.pump(wake).await;
            }
        }
    }

    fn finish(mut self) -> Report {
        self.drain_byzantine();
        self.check();
        self.report.digest = self.world.auditor().state();
        self.report
    }
}

/// The `BLOCK_BOUND` of an honest peer whose quota refills one message every `honest`, for a
/// blockable frame on `channel` from the Byzantine peer, whose quota refills one message every
/// `byzantine`: on channel 1, the Byzantine peer's send and the honest peer's receipt; on
/// channel 0, the retry delay, the honest peer's request, the Byzantine peer's answer and its
/// receipt; then [BLOCK_MARGIN].
fn block_bound(
    channel: u64,
    retry_delay: Duration,
    byzantine: Duration,
    honest: Duration,
) -> Duration {
    let transfer = if channel == CHANNEL_BROADCAST {
        byzantine + honest
    } else {
        retry_delay + honest + byzantine + honest
    };
    transfer + BLOCK_MARGIN
}

/// `topology` with peer `id` at `address`.
fn moved(topology: &Topology, id: usize, address: SocketAddr) -> Topology {
    let mut peers = topology.peers.clone();
    peers[id].address = address;
    Topology {
        peers,
        base_port: topology.base_port,
        tracked_peer_sets: topology.tracked_peer_sets,
        pk_to_id: topology.pk_to_id.clone(),
    }
}

/// The `(id, key)` requests of a flood of `count`: one to `MAX_FLOOD` of them, each drawn by
/// `draw` or, with `repeat`, all equal to the first.
fn flood(count: u8, repeat: bool, mut draw: impl FnMut() -> (u64, u8)) -> Vec<(u64, u8)> {
    let first = draw();
    let mut requests = vec![first];
    for _ in 1..1 + count % MAX_FLOOD {
        requests.push(if repeat { first } else { draw() });
    }
    requests
}

/// The second byte of a pair fault from `from` to `to` among `peers` peers, which names `to` by
/// its offset after `from`.
const fn offset(from: PeerId, to: PeerId, peers: u8) -> u8 {
    (to + peers - from - 1) % peers
}

/// Tracks peer set `index` at `oracle`, the network of peer `id`: the split of the
/// `lookup_hosts` target restricted to the peers whose bit is set in `mask`, and `id` itself.
async fn register(oracle: &mut PeerOracle, topology: &Topology, id: usize, index: u64, mask: u8) {
    let keep = |peer: &PeerId| *peer as usize == id || mask & (1 << peer) != 0;
    let (primary, secondary) = Lookup::split(0, id as PeerId, topology.peers.len());
    let primary: Vec<_> = primary.into_iter().filter(keep).collect();
    let secondary: Vec<_> = secondary.into_iter().filter(keep).collect();
    Lookup::register_split(oracle, index, topology, &primary, &secondary).await;
}

/// The configuration of the network of peer `id` among `peers`.
fn config(
    peers: &[PeerInfo],
    id: usize,
    mailbox: NonZeroUsize,
    block: Duration,
) -> lookup::Config<Cups<Sake<PublicKey>, ChaCha20Poly1305>> {
    let info = &peers[id];
    let names = peers.iter().map(|peer| &peer.public_key);
    let mut config = lookup::Config::recommended(
        handshake(&info.signer, 1),
        NAMESPACE,
        info.address,
        peer_set_limit(names, &info.public_key),
        max_message_size(),
        mailbox,
    );
    config.allow_private_ips = true;
    config.tracked_peer_sets = TRACKED_SETS;
    config.block_duration = block;
    config
}

/// The reconnect bound of the `lookup_hosts` target for the configuration of peer 0.
fn reconnect_bound(
    peers: &[PeerInfo],
    count: usize,
    mailbox: NonZeroUsize,
    block: Duration,
) -> Duration {
    let config = config(peers, 0, mailbox, block);
    hosts::cycle(
        config.peer_connection_cooldown,
        config.dial_timeout.get(),
        config.handshake_timeout.get(),
    ) * RECONNECT_CYCLES
        + config.dial_frequency.get() * count as u32
}

/// Incarnations a peer runs at most with `events` fault events: the start, one per event and one
/// at the heal.
fn incarnations(events: usize) -> u32 {
    events as u32 + 2
}

/// The longest simulated time `operation` takes, without the isolations after it.
fn operation_bound(operation: &Operation) -> Duration {
    match operation {
        Operation::Sleep { ms } => Duration::from_millis(u64::from(1 + ms % MAX_SLEEP_MS)),
        Operation::BroadcastGet { .. } => GET_WAIT,
        Operation::Byzantine {
            action: ByzantineAction::Garbage { .. },
            ..
        } => GARBAGE_WAIT * 2,
        _ => Duration::ZERO,
    }
}

/// The longest time the steps of a run of `input` can take, without the runtime's own cycles,
/// from the input's peers, operations, fault events, quotas and timeouts (module docs).
fn longest_run(input: &FuzzInput) -> Duration {
    let peers = input.peers as usize;
    let honest = peers as u32 - 1;
    let incarnations = incarnations(input.plan.events.len());
    // At most one isolation per incarnation of an honest peer, wherever it happens.
    let isolations = (ISOLATION_GRACE + CHALLENGE_WAIT) * (honest * incarnations);
    let operations = STARTUP
        + input
            .operations
            .iter()
            .map(operation_bound)
            .sum::<Duration>()
        + input
            .plan
            .events
            .iter()
            .map(|event| event.delay)
            .sum::<Duration>()
        + isolations;
    // A sender's quota admits at most its burst plus its rate per second per recipient, channel
    // and incarnation; the answers to those requests after the heal at most double that.
    let backlog = 2 * CHANNELS * QUOTA * (operations.as_secs() as u32 + 1 + incarnations);
    let fast = Quota::per_second(NZU32!(QUOTA)).replenish_interval();
    let slowest = if input.slow.is_some() {
        Quota::per_second(NZU32!(SLOW_QUOTA)).replenish_interval()
    } else {
        fast
    };
    let signer = ed25519::PrivateKey::from_seed(0);
    let peer = PeerInfo {
        public_key: signer.public_key(),
        signer,
        address: address_after(host_ip(0), 0),
    };
    let mailbox = NonZeroUsize::new(MAILBOX_SIZES[input.mailbox as usize % MAILBOX_SIZES.len()])
        .expect("mailbox sizes are positive");
    let reconnect = reconnect_bound(&[peer], peers, mailbox, input.block_duration());
    let quiet = reconnect + READ_WRITE_TIMEOUT + slowest * (backlog + 1) + QUIET_MARGIN;
    let resolver =
        (input.fetch_timeout() + input.retry_delay()) * RECOVERY_ATTEMPTS + MAX_PRODUCER_DELAY;
    let block_report = block_bound(CHANNEL_RESOLVER, input.retry_delay(), fast, slowest);
    // Per honest peer: the first request, the wait for a request to the successor, its answer
    // and the margin.
    let errors = (resolver
        + (input.fetch_timeout() + input.retry_delay()) * (ERROR_PICKS + 2 * RECOVERY_ATTEMPTS)
        + MAX_PRODUCER_DELAY
        + input.fetch_timeout()
        + BLOCK_MARGIN)
        * honest;
    // Under the short block the unblock check, otherwise the fetches of the blockers.
    let last = if input.short_block() {
        input.block_duration() + reconnect + resolver
    } else {
        resolver * honest
    };
    let recovery = PROBE_INTERVAL * RECOVERY_ATTEMPTS + resolver + errors + block_report + last;
    operations + quiet + recovery
}

/// The simulated time after which a run of `input` panics with `runtime timeout`: twice
/// [longest_run].
fn run_cap(input: &FuzzInput) -> Duration {
    longest_run(input) * 2
}

/// The runtime of a run: the input's seed, its socket buffers, [READ_WRITE_TIMEOUT] and
/// [run_cap] of the input.
fn runner(input: &FuzzInput) -> deterministic::Runner {
    let buffer = SOCKET_BUFFERS[input.buffer as usize % SOCKET_BUFFERS.len()];
    let buffer = NonZeroUsize::new(buffer).expect("socket buffers are positive");
    let timeout: NonZeroDuration = NZDuration!(READ_WRITE_TIMEOUT);
    deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(input.seed)
            .with_send_window_size(buffer)
            .with_read_buffer_size(buffer)
            .with_read_write_timeout(Some(timeout))
            .with_timeout(Some(run_cap(input))),
    )
}

/// Runs the input with harness-side faults planted.
fn run_planted(input: FuzzInput, plant: Plant) -> Report {
    runner(&input).orchestrate(|world| async move {
        let mut cluster = Cluster::new(world, &input, plant).await;
        let operations = input.operations.len();
        let mut events = input.plan.events.iter().peekable();
        for (index, operation) in input.operations.iter().cloned().enumerate() {
            while let Some(event) = events.next_if(|event| event.position(operations) <= index) {
                cluster.fault(event).await;
            }
            cluster.operate(operation).await;
            if index == 0 && plant.abort_broadcast {
                let first = cluster.honest_peers()[0];
                if let Some(engines) = cluster.engines(first) {
                    engines.broadcast.abort();
                }
            }
            cluster.drain_byzantine();
            cluster.check();
            cluster.isolate().await;
        }
        for event in events {
            cluster.fault(event).await;
        }
        cluster.heal().await;
        cluster.quiet().await;
        cluster.recover_broadcast().await;
        cluster.recover_fetches().await;
        cluster.retry_errors().await;
        cluster.bound_blocks().await;
        cluster.recover_blocked().await;
        cluster.recover_unblock().await;
        if plant.overrun {
            cluster.world.sleep(run_cap(&input)).await;
        }
        cluster.finish()
    })
}

/// Runs one input and returns what it did. Panics on an oracle violation.
pub fn run(input: FuzzInput) -> Report {
    run_planted(input, Plant::default())
}

/// Fuzzing entry point of the `authenticated_resolver_broadcast` target.
pub fn fuzz(input: FuzzInput) {
    run(input);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::FaultEvent;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    /// The Byzantine peer of the four-peer scripts.
    const BYZANTINE: u8 = 2;

    fn decode(data: &[u8]) -> FuzzInput {
        FuzzInput::arbitrary_take_rest(Unstructured::new(data)).unwrap()
    }

    /// A four-peer input with the first value of every knob.
    fn input(operations: Vec<Operation>, events: Vec<FaultEvent>) -> FuzzInput {
        FuzzInput {
            seed: 7,
            peers: MIN_PEERS as u8,
            mailbox: 0,
            buffer: 0,
            slow: None,
            priorities: 0,
            deque: 0,
            block: 0,
            fetch_timeout: 0,
            retry_delay: 0,
            producer_delay: 0,
            operations,
            plan: FaultPlan { events },
        }
    }

    /// Waits about two seconds, so every pair has connected.
    fn settle() -> Vec<Operation> {
        vec![
            Operation::Sleep {
                ms: MAX_SLEEP_MS - 1
            };
            4
        ]
    }

    fn panic_message(result: std::thread::Result<Report>) -> String {
        let payload = result.expect_err("the planted fault must fire");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    }

    fn planted(input: FuzzInput, plant: Plant) -> String {
        panic_message(catch_unwind(AssertUnwindSafe(|| run_planted(input, plant))))
    }

    #[test]
    fn empty_input_decodes_to_a_fault_free_baseline() {
        let input = decode(&[]);
        assert_eq!(input.operations.len(), 1);
        assert!(matches!(
            input.operations[0],
            Operation::ResolverFetch { peer: 0, key: 0 }
        ));
        assert_eq!(input.peers as usize, MIN_PEERS);
        assert_eq!((input.mailbox, input.buffer, input.slow), (0, 0, None));
        assert_eq!((input.priorities, input.deque, input.block), (0, 0, 0));
        assert_eq!(
            (input.fetch_timeout, input.retry_delay, input.producer_delay),
            (0, 0, 0)
        );
        assert!(input.plan.events.is_empty());
        assert_eq!(MAILBOX_SIZES[0], 32);
        assert_eq!(SOCKET_BUFFERS[0], 64 * 1024);
    }

    #[test]
    fn decoded_inputs_stay_in_bounds() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for len in 0..512 {
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect();
            let input = decode(&data);
            assert!((1..=MAX_OPERATIONS).contains(&input.operations.len()));
            assert!((MIN_PEERS..=MAX_PEERS).contains(&(input.peers as usize)));
            assert!(input.producer_delay() <= MAX_PRODUCER_DELAY);
            assert!(input.plan.events.len() <= hosts::MAX_FAULTS);
        }
    }

    #[test]
    fn settings_decode_before_the_operations() {
        let settings = |tail: &[u8]| {
            let mut data = vec![0u8; 8];
            data.extend([1, 2, 1, 1, 5, 2, 1, 2, 1, 9]);
            data.extend(tail);
            let input = decode(&data);
            (
                input.peers,
                input.mailbox,
                input.buffer,
                input.slow,
                input.priorities,
                input.deque,
                input.block,
                input.fetch_timeout,
                input.retry_delay,
                input.producer_delay,
            )
        };
        let short = settings(&[]);
        assert_eq!(short, (5, 2, 1, Some(0), 5, 2, 1, 2, 1, 9));
        assert_eq!(short, settings(&[u8::MAX; 64]));
    }

    #[test]
    fn slow_peer_byte_keeps_the_other_settings_in_place() {
        let decode_with = |slow: u8| {
            let mut data = vec![0u8; 8];
            data.extend([1, 2, 1, slow, 5, 2, 1, 2, 1, 9, 3]);
            data.extend([0x42; 40]);
            decode(&data)
        };
        let settings = |input: &FuzzInput| {
            (
                input.peers,
                input.mailbox,
                input.buffer,
                input.priorities,
                input.deque,
                input.block,
                input.fetch_timeout,
                input.retry_delay,
                input.producer_delay,
                format!("{:?}", input.operations),
                format!("{:?}", input.plan),
            )
        };
        let base = decode_with(0);
        for slow in 0..=u8::MAX {
            let input = decode_with(slow);
            let expected = (slow % 2 == 1).then_some(slow / 2);
            assert_eq!(input.slow, expected);
            assert_eq!(settings(&input), settings(&base));
        }
    }

    #[test]
    fn floods_repeat_only_when_asked() {
        for count in 0..=u8::MAX {
            let mut next = 0u64;
            let mut draw = || {
                next += 1;
                (next, next as u8)
            };
            let fresh = flood(count, false, &mut draw);
            let repeated = flood(count, true, &mut draw);
            let len = 1 + (count % MAX_FLOOD) as usize;
            assert_eq!(fresh.len(), len);
            assert_eq!(repeated.len(), len);
            assert_eq!(fresh.iter().collect::<BTreeSet<_>>().len(), len);
            assert!(repeated.iter().all(|request| *request == repeated[0]));
        }
    }

    #[test]
    fn a_move_changes_only_that_address() {
        let peers: Vec<_> = (0..MAX_PEERS)
            .map(|id| {
                let signer = ed25519::PrivateKey::from_seed(id as u64);
                PeerInfo {
                    public_key: signer.public_key(),
                    signer,
                    address: address_after(host_ip(id), 0),
                }
            })
            .collect();
        let pk_to_id = peers
            .iter()
            .enumerate()
            .map(|(id, peer)| (peer.public_key.clone(), id as PeerId))
            .collect();
        let topology = Topology {
            peers,
            base_port: BASE_PORT,
            tracked_peer_sets: TRACKED_SETS,
            pk_to_id,
        };
        for id in 0..MAX_PEERS {
            let address = address_after(host_ip(id), MAX_INCARNATIONS as u16);
            let after = moved(&topology, id, address);
            for (peer, (before, now)) in topology.peers.iter().zip(&after.peers).enumerate() {
                assert_eq!(before.public_key, now.public_key);
                let expected = if peer == id { address } else { before.address };
                assert_eq!(now.address, expected);
            }
            assert_eq!(after.pk_to_id, topology.pk_to_id);
        }
    }

    #[test]
    fn pair_faults_name_the_intended_peers() {
        for peers in MIN_PEERS as u8..=MAX_PEERS as u8 {
            for from in 0..peers {
                for to in (0..peers).filter(|&to| to != from) {
                    let pair = hosts::pair(from, offset(from, to, peers), peers as usize);
                    assert_eq!(pair, (from as usize, to as usize));
                }
            }
        }
    }

    #[test]
    fn run_cap_follows_the_input() {
        let base = longest_run(&decode(&[]));
        let mut sleeping = decode(&[]);
        sleeping.operations = vec![Operation::Sleep { ms: 499 }];
        assert_eq!(longest_run(&sleeping), base + Duration::from_millis(500));
        let mut slow = decode(&[]);
        slow.slow = Some(0);
        assert!(longest_run(&slow) > base);
        let mut patient = decode(&[]);
        patient.fetch_timeout = 2;
        assert!(longest_run(&patient) > base);
        let mut larger = decode(&[]);
        larger.peers = MAX_PEERS as u8;
        assert!(longest_run(&larger) > base);
        assert_eq!(run_cap(&sleeping), longest_run(&sleeping) * 2);
    }

    #[test]
    fn values_are_bounded_and_corruption_changes_them() {
        for key in 0..=u8::MAX {
            let value = ground_truth(key);
            assert!((MIN_VALUE..=MAX_VALUE).contains(&value.len()));
            for salt in 0..=u8::MAX {
                assert_ne!(corrupt(key, salt), value);
            }
        }
    }

    #[test]
    fn challenge_keys_stay_below_the_key_limit() {
        assert_eq!(
            challenge_key(MAX_INCARNATIONS - 1),
            CHALLENGE_BASE + MAX_INCARNATIONS as u8 - 1
        );
    }

    #[test]
    fn byzantine_frames_parse_as_intended() {
        let request = frame::request(0x0102_0304_0506_0708, 9);
        assert_eq!(
            frame::parse_request(IoBuf::from(request.clone())),
            Some((0x0102_0304_0506_0708, 9))
        );
        let mut trailing = request;
        trailing.push(0);
        assert_eq!(frame::parse_request(IoBuf::from(trailing)), None);
        assert_eq!(frame::parse_request(IoBuf::from(frame::error(1))), None);
        let response = frame::response(1, &ground_truth(3));
        assert_eq!(frame::parse_request(IoBuf::from(response)), None);
        for tag in 0..=u8::MAX {
            let unknown = frame::unknown(1, tag);
            assert!(unknown[8] > 2, "tag {tag} gives a known tag");
        }
    }

    #[test]
    fn malformed_messages_do_not_decode() {
        let note = Note {
            sender: 1,
            sequence: 2,
            body: vec![3; 4],
        };
        let cfg = RangeCfg::from(0..=MAX_BODY);
        let bytes = note.encode().to_vec();
        let decoded = Note::read_cfg(&mut IoBuf::from(bytes.clone()), &cfg).unwrap();
        assert_eq!(decoded, note);
        for len in 0..bytes.len() {
            let truncated = IoBuf::from(bytes[..len].to_vec());
            assert!(<Note as commonware_codec::Decode>::decode_cfg(truncated, &cfg).is_err());
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(
            <Note as commonware_codec::Decode>::decode_cfg(IoBuf::from(trailing), &cfg).is_err()
        );
    }

    #[test]
    fn message_size_admits_every_frame() {
        let limit = max_message_size() as usize;
        let largest = Note {
            sender: 0,
            sequence: 0,
            body: vec![0; MAX_BODY],
        };
        assert!(largest.encode_size() + MAX_MALFORMED <= limit);
        assert!(frame::response(0, &Bytes::from(vec![0; MAX_VALUE])).len() <= limit);
        assert!(frame::unknown(0, 0).len() + MAX_MALFORMED <= limit);
        assert!(frame::request(0, 0).len() + MAX_MALFORMED <= limit);
    }

    #[test]
    fn probe_traffic_fits_the_slowest_quota() {
        // One frame per fetch timeout, or per probe interval, per direction refills faster than
        // it arrives, the quiet margin refills a whole burst, and an attempt's producer delay is
        // shorter than any fetch timeout.
        let slow = Quota::per_second(NZU32!(SLOW_QUOTA));
        let shortest = FETCH_TIMEOUTS.iter().copied().min().unwrap();
        assert!(slow.replenish_interval() < shortest.min(PROBE_INTERVAL));
        assert!(QUIET_MARGIN >= slow.replenish_interval() * slow.burst_size().get());
        assert!(MAX_PRODUCER_DELAY < shortest);
    }

    #[test]
    fn empty_input_runs_the_fault_free_baseline() {
        run(decode(&[]));
    }

    #[test]
    fn short_inputs_run() {
        for len in [1usize, 2, 9, 17, 31] {
            let data: Vec<u8> = (0..len).map(|index| (index * 37 + 11) as u8).collect();
            run(decode(&data));
        }
    }

    /// A script with every operation, every Byzantine action and faults.
    fn mixed() -> FuzzInput {
        let mut operations = settle();
        operations.extend([
            Operation::ResolverFetch { peer: 0, key: 1 },
            Operation::ResolverFetchTargeted {
                peer: 1,
                key: 2,
                targets: 1 << BYZANTINE,
            },
            Operation::Sleep { ms: 200 },
            Operation::Byzantine {
                target: 1,
                action: ByzantineAction::CorruptResponse,
            },
            Operation::BroadcastSend {
                peer: 2,
                recipients: 3,
                body: 40,
                duplicate: false,
            },
            Operation::BroadcastSubscribe {
                peer: 0,
                message: 0,
            },
            Operation::BroadcastGet {
                peer: 2,
                message: 0,
            },
            Operation::Byzantine {
                target: 0,
                action: ByzantineAction::Broadcast {
                    duplicate: true,
                    body: 0,
                },
            },
            Operation::Byzantine {
                target: 2,
                action: ByzantineAction::MalformedBroadcast { size: 3 },
            },
            Operation::Byzantine {
                target: 0,
                action: ByzantineAction::MalformedResolver { size: 4 },
            },
            Operation::Byzantine {
                target: 1,
                action: ByzantineAction::ErrorReply,
            },
            Operation::Byzantine {
                target: 1,
                action: ByzantineAction::Requests {
                    count: 5,
                    repeat: true,
                },
            },
            Operation::Byzantine {
                target: 2,
                action: ByzantineAction::Garbage {
                    size: 100,
                    hold: true,
                },
            },
            Operation::Burst { peer: 1, count: 6 },
            Operation::UpdatePeerSet { mask: 0b1011 },
            Operation::PublishKey { peer: 0, key: 30 },
            Operation::ResolverFetch { peer: 1, key: 30 },
            Operation::ResolverRetain {
                peer: 1,
                modulus: 2,
                rem: 1,
            },
            Operation::ResolverCancel { peer: 0, key: 1 },
            Operation::ResolverClear { peer: 2 },
            Operation::Sleep { ms: 300 },
        ]);
        let operations_len = operations.len();
        let at = |index: usize| ((index * 256).div_ceil(operations_len + 1)) as u8;
        let events = vec![
            FaultEvent {
                at: at(8),
                fault: Fault::Restart {
                    peer: 1,
                    new_port: true,
                },
                delay: Duration::from_millis(100),
            },
            FaultEvent {
                at: at(16),
                fault: Fault::LimitBandwidth {
                    peer: 0,
                    egress: Some(2 * 1024),
                    ingress: Some(2 * 1024),
                },
                delay: Duration::from_secs(1),
            },
            FaultEvent {
                at: at(20),
                fault: Fault::Crash { peer: 3 },
                delay: Duration::ZERO,
            },
        ];
        let mut input = input(operations, events);
        input.slow = Some(1);
        input.mailbox = 2;
        input.buffer = 2;
        input.priorities = 0b101;
        input.producer_delay = 7;
        input
    }

    #[test]
    fn runs_repeat() {
        assert_eq!(run(mixed()), run(mixed()));
        let mut short = mixed();
        short.block = SHORT_BLOCK as u8;
        let mut again = mixed();
        again.block = SHORT_BLOCK as u8;
        assert_eq!(run(short), run(again));
    }

    #[test]
    fn corrupt_acceptance_fails_resolver_integrity() {
        let mut operations = settle();
        operations.extend([
            Operation::ResolverFetchTargeted {
                peer: 0,
                key: 0,
                targets: 1 << BYZANTINE,
            },
            Operation::Sleep { ms: 200 },
            Operation::Byzantine {
                target: 0,
                action: ByzantineAction::CorruptResponse,
            },
            Operation::Sleep { ms: 200 },
        ]);
        let plant = Plant {
            accept_corrupt: true,
            ..Plant::default()
        };
        let message = planted(input(operations, vec![]), plant);
        assert!(
            message.starts_with("RESOLVER_INTEGRITY violated"),
            "{message}"
        );
    }

    #[test]
    fn corrupt_producers_fail_resolver_integrity() {
        let plant = Plant {
            corrupt_produce: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(
            message.starts_with("RESOLVER_INTEGRITY violated"),
            "{message}"
        );
    }

    #[test]
    fn unrecorded_fetches_fail_resolver_integrity() {
        let plant = Plant {
            forget_fetches: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(
            message.starts_with("RESOLVER_INTEGRITY violated"),
            "{message}"
        );
    }

    #[test]
    fn changed_copy_fails_broadcast_integrity() {
        let operations = vec![
            Operation::BroadcastSend {
                peer: 0,
                recipients: 3,
                body: 8,
                duplicate: false,
            },
            Operation::BroadcastGet {
                peer: 0,
                message: 0,
            },
        ];
        let plant = Plant {
            corrupt_copy: true,
            ..Plant::default()
        };
        let message = planted(input(operations, vec![]), plant);
        assert!(
            message.starts_with("BROADCAST_INTEGRITY violated"),
            "{message}"
        );
    }

    #[test]
    fn rejected_ground_truth_fails_block_no_honest() {
        let plant = Plant {
            reject_valid: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("BLOCK_NO_HONEST violated"), "{message}");
    }

    #[test]
    fn block_without_cause_fails_block_cause() {
        let plant = Plant {
            block_without_cause: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("BLOCK_CAUSE violated"), "{message}");
    }

    #[test]
    fn stopped_engine_fails_actor_liveness() {
        let plant = Plant {
            abort_broadcast: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ACTOR_LIVENESS violated"), "{message}");
    }

    #[test]
    fn cutoff_without_block_fails_isolation() {
        let plant = Plant {
            assume_blocked: true,
            challenges: Challenges::Request,
            ..Plant::default()
        };
        let message = planted(input(settle(), vec![]), plant);
        assert!(
            message.starts_with("CROSS_CHANNEL_BLOCK_ISOLATION violated"),
            "{message}"
        );
    }

    #[test]
    fn broadcast_challenge_alone_fails_isolation() {
        let plant = Plant {
            assume_blocked: true,
            challenges: Challenges::Broadcast,
            ..Plant::default()
        };
        let message = planted(input(settle(), vec![]), plant);
        assert!(
            message.starts_with("CROSS_CHANNEL_BLOCK_ISOLATION violated"),
            "{message}"
        );
    }

    #[test]
    fn unheld_error_key_fails_error_retry() {
        let plant = Plant {
            unheld_error_key: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ERROR_RETRY violated"), "{message}");
    }

    #[test]
    fn silent_error_reply_fails_error_retry() {
        let plant = Plant {
            silent_error_reply: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ERROR_RETRY violated"), "{message}");
    }

    #[test]
    fn unsent_error_request_fails_error_retry() {
        let plant = Plant {
            unsent_error_request: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ERROR_RETRY violated"), "{message}");
    }

    #[test]
    fn unanswered_error_request_fails_error_retry() {
        let plant = Plant {
            unanswered_error_request: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ERROR_RETRY violated"), "{message}");
    }

    #[test]
    fn late_error_delivery_fails_error_retry() {
        let plant = Plant {
            late_error_delivery: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ERROR_RETRY violated"), "{message}");
    }

    #[test]
    fn misdirected_error_fetch_fails_error_retry() {
        let plant = Plant {
            misdirected_error_fetch: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ERROR_RETRY violated"), "{message}");
    }

    #[test]
    fn early_retry_fails_error_retry() {
        let plant = Plant {
            early_retry: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ERROR_RETRY violated"), "{message}");
    }

    #[test]
    fn early_helper_request_fails_error_retry() {
        let plant = Plant {
            early_helper_request: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ERROR_RETRY violated"), "{message}");
    }

    #[test]
    fn refused_retry_fails_error_retry() {
        let plant = Plant {
            refused_retry: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ERROR_RETRY violated"), "{message}");
    }

    #[test]
    fn stale_error_reply_fails_error_retry() {
        let plant = Plant {
            stale_error_reply: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ERROR_RETRY violated"), "{message}");
    }

    #[test]
    fn valued_error_reply_fails_error_retry() {
        let plant = Plant {
            valued_error_reply: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ERROR_RETRY violated"), "{message}");
    }

    #[test]
    fn corrupt_error_reply_fails_error_retry() {
        let plant = Plant {
            corrupt_error_reply: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("ERROR_RETRY violated"), "{message}");
    }

    #[test]
    fn deaf_resolvers_fail_isolation() {
        let plant = Plant {
            deaf_resolver: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(
            message.starts_with("CROSS_CHANNEL_BLOCK_ISOLATION violated"),
            "{message}"
        );
    }

    #[test]
    fn harmless_broadcast_frame_fails_block_bound() {
        let plant = Plant {
            harmless_broadcast_frame: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("BLOCK_BOUND violated"), "{message}");
    }

    #[test]
    fn harmless_resolver_answer_fails_block_bound() {
        let plant = Plant {
            harmless_resolver_answer: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.starts_with("BLOCK_BOUND violated"), "{message}");
    }

    #[test]
    fn silent_byzantine_peer_fails_unblock_recovery() {
        let mut input = decode(&[]);
        input.block = SHORT_BLOCK as u8;
        let plant = Plant {
            silent_unblock: true,
            ..Plant::default()
        };
        let message = planted(input, plant);
        assert!(
            message.starts_with("UNBLOCK_RECOVERY violated"),
            "{message}"
        );
    }

    #[test]
    fn blackhole_before_broadcast_probes_fails_broadcast_recovery() {
        let plant = Plant {
            blackhole_before_broadcast: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(
            message.starts_with("BROADCAST_RECOVERY violated"),
            "{message}"
        );
    }

    #[test]
    fn blackhole_before_resolver_probes_fails_resolver_recovery() {
        let plant = Plant {
            blackhole_before_fetches: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(
            message.starts_with("RESOLVER_RECOVERY violated"),
            "{message}"
        );
    }

    #[test]
    fn blackhole_before_blocked_fetches_fails_resolver_recovery() {
        let plant = Plant {
            blackhole_before_blocked_fetches: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(
            message.starts_with("RESOLVER_RECOVERY violated"),
            "{message}"
        );
    }

    #[test]
    fn run_cap_fires_on_a_run_past_it() {
        let plant = Plant {
            overrun: true,
            ..Plant::default()
        };
        let message = planted(decode(&[]), plant);
        assert!(message.contains("runtime timeout"), "{message}");
    }
}
