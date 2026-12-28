//! The `lookup` network at its transport boundary: bounded buffers, a Byzantine peer, peer
//! blocking and faults, on one simulated machine per peer.
//!
//! # Threat model
//!
//! Four or five peers run [lookup] on their own hosts of [deterministic::Runner::orchestrate].
//! The middle peer (`peers / 2`) is Byzantine: its network runs the honest code, but the harness
//! makes it send invalid application payloads and open raw connections that write random bytes
//! to an honest listener without a handshake. Every other peer is honest. An honest peer's
//! application reads its channel, and it blocks the sender of an invalid payload with
//! [commonware_p2p::Blocker::block]. In `lookup` a block closes every connection with the
//! blocked peer and refuses it until `block_duration` ends, which is longer than any run.
//! `lookup` never blocks a peer on its own: a frame that fails to decode only closes its
//! connection. A restarted peer forgets its blocks.
//!
//! Every peer registers one peer set that gives each pair one dialer: a peer dials the peers
//! numbered below it and accepts the peers numbered above it. So honest peers numbered below the
//! Byzantine peer refuse its dials once they block it, and honest peers numbered above it stop
//! dialing it. Buffers are small: the actors' mailboxes hold one to 32 messages, the runtime's
//! sockets have a send window and a read buffer of 256 B to 64 KiB, and one peer may have a
//! lower channel quota than the others, so it reads its connections more slowly than they send
//! to it.
//!
//! # Operations and faults
//!
//! The input's operations send payloads, read one message at every peer that expects one,
//! send bursts to one peer past the sender's quota and the mailboxes (waiting at the retry time
//! the sender returns, or not), pause a peer's application, send invalid payloads from the
//! Byzantine peer, make an honest peer block the Byzantine peer, and write random bytes to an
//! honest listener on a raw connection from the Byzantine peer's machine. The input's tail gives
//! a fault plan of the `lookup_hosts` target ([FaultPlan]): crash and restart machines,
//! partition and heal pairs, take machines offline, fail or blackhole one direction of a link,
//! and cap bandwidth. A restart keeps the machine's port. After the last operation, one heal
//! lifts every fault, restarts every down machine and ends every pause.
//!
//! The four regimes the run combines:
//!
//! 1. abrupt reconnect: crashes and restarts, after which the pairs connect again and deliver;
//! 2. backpressure: bursts, pauses, bandwidth caps, small windows and a slow peer fill the
//!    sender's quota, the mailboxes and the socket windows, which drain after the heal;
//! 3. blocking and malformed frames: invalid payloads and explicit blocks close the Byzantine
//!    peer's connections, and raw random bytes reach the honest listeners;
//! 4. recovery: after temporary link and peer faults heal, every honest pair delivers again.
//!
//! A run that is still executing after twice the longest time its steps can take panics with
//! `runtime timeout`. Each iteration of the runtime's event loop advances its clock, so this also
//! ends a run whose tasks stay ready forever.
//!
//! # Oracles
//!
//! - `INTEGRITY`: every message a peer reads was accepted for it by its sender, in order per
//!   pair, each at most once ([Expectations]). A message may be lost. A message that reached a
//!   peer before its sender crashed is still expected.
//! - `BLOCK`: the blocked set an honest peer's network reports
//!   ([commonware_p2p::Blocker::blocked]) holds no honest peer, and the blocked set of every
//!   peer holds only peers its application asked it to block since its last start. The sets
//!   are read after every operation, before every crash and throughout the recovery check.
//! - `ISOLATION`: once an honest peer's network reports a block, nothing the blocked peer sends
//!   after a grace of [ISOLATION_GRACE] reaches the blocker until the blocker restarts. The
//!   network must report the block within [BLOCK_BOUND]. Before it asks for a block, the harness
//!   witnesses a working connection: the blocked peer sends to the blocker until the blocker
//!   reads one of those messages, within [WITNESS_BOUND]. Right after the grace, the blocked
//!   peer sends one message to the blocker, and after a witnessed block the harness reads the
//!   blocker for [CHALLENGE_WAIT]. Every later read is judged too, and each probe round of the
//!   recovery check sends one more such message for every block in force. Every block an
//!   application asks for, during the operations or the recovery check, goes through these
//!   steps.
//! - `RATE`: when a sender's check refuses a recipient, it returns a retry time after the check
//!   and at most one refill interval later, and a check at that time admits the recipient.
//!   Nothing else uses the sender meanwhile.
//! - `RECOVERY`: after the heal, every ordered pair of honest peers delivers a fresh message
//!   within a bound derived from the configuration (`recovery_bound`): the connection
//!   attempts of the `lookup_hosts` reconnect check, one socket read or write timeout for an
//!   operation that started before the heal, and the time the slowest quota needs to admit
//!   every message the pair's sender accepted before. The time the harness spends carrying out a
//!   block during the check extends the bound. While a block is in force, the check runs until
//!   that bound ends.
//! - `RUNNING`: the channel of a peer whose network runs never closes.

use crate::{
    Lookup, MAX_SLEEP_DURATION_MS, NetworkScheme, PeerId, PeerInfo, PeerNetwork, SEQUENCE_SIZE,
    TRACKED_PEER_SETS, Topology, handshake,
    hosts::{
        self, BASE_PORT, Expectations, Fault, FaultPlan, Faults, HostScheme as _, PROBE_INTERVAL,
        RECONNECT_CYCLES, Violation, address_after, host_ip,
    },
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_cryptography::{ChaCha20Poly1305, Signer as _, ed25519};
use commonware_p2p::{
    BlockedSubscription, Blocker as _, CheckedSender as _, LimitedSender as _, Receiver as _,
    Recipients, Sender as _,
    authenticated::{lookup, peer_set_limit},
};
use commonware_runtime::{
    Clock as _, IoBuf, Network as _, Quota, Sink as _, Supervisor as _,
    deterministic::{self, Context, Host, World, network::Oracle},
};
use commonware_stream::{cups::Cups, sake::Sake};
use commonware_utils::{NZDuration, NZU32, NZUsize, NonZeroDuration, ordered::Set};
use futures::future::{BoxFuture, select_all};
use rand::{RngExt as _, seq::SliceRandom};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    net::IpAddr,
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime},
};

const MIN_PEERS: usize = 4;
const MAX_PEERS: usize = 5;
const MAX_OPERATIONS: usize = 32;

/// Largest application payload a peer accepts; every payload fits.
const MAX_MESSAGE_SIZE: u32 = 1024;

/// A payload starts with the low bytes of the run's sequence number and a tag.
const HEADER: usize = SEQUENCE_SIZE + 1;

/// Longest payload body after the header.
const MAX_BODY: usize = 1000;

/// Tag of a payload the honest application accepts. Any other tag makes a payload invalid.
const VALID: u8 = 0;

/// Body size of the messages the harness itself sends: probes and the isolation message.
const PROBE_BODY: usize = 12;

/// Capacity of the actors' mailboxes, chosen per run; the first is the baseline.
const MAILBOX_SIZES: [usize; 3] = [32, 4, 1];

/// Send window and read buffer of every socket in bytes, chosen per run; the first is the
/// runtime's default.
const SOCKET_BUFFERS: [usize; 3] = [64 * 1024, 4 * 1024, 256];

/// Channel quota of every peer, in messages per second.
const QUOTA: u32 = 16;

/// Channel quota of the slow peer, in messages per second.
const SLOW_QUOTA: u32 = 2;

/// Most messages of one burst: twice the burst a fast quota admits at once.
const MAX_BURST: u8 = 2 * QUOTA as u8;

/// The unit of a pause of a peer's application.
const PAUSE_STEP: Duration = Duration::from_millis(100);

/// Longest pause of a peer's application, in [PAUSE_STEP]s.
const MAX_PAUSE_STEPS: u8 = 100;

/// Most random bytes one raw connection writes.
const MAX_GARBAGE: usize = 256;

/// Time a raw connection may take to connect or to write.
const GARBAGE_WAIT: Duration = Duration::from_secs(1);

/// Timeout of every socket read and write call, set on the runtime.
const READ_WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Time within which a peer's network reports a block its application asked for.
pub const BLOCK_BOUND: Duration = Duration::from_secs(10);

/// Interval at which the harness polls a blocked set while it waits for a block.
const BLOCK_POLL: Duration = Duration::from_millis(10);

/// Time after a reported block within which the blocker's connections with the blocked peer
/// are closed. A block closes them in the step that reports it, so this is ample.
pub const ISOLATION_GRACE: Duration = Duration::from_secs(1);

/// Time within which a blocker must read a message of the peer it is about to block for the
/// block to count as witnessed. A first connection of the run forms well within it.
pub const WITNESS_BOUND: Duration = Duration::from_secs(30);

/// Time the harness reads a blocker after the blocked peer sent it a message past the cut-off.
pub const CHALLENGE_WAIT: Duration = Duration::from_secs(1);

/// Time the networks run after they start and before the first operation. A network binds its
/// listener a few runtime cycles after it starts; a raw connection dialed earlier fails.
const STARTUP: Duration = Duration::from_millis(100);

/// Namespace of every peer's network.
const NAMESPACE: &[u8] = b"_COMMONWARE_P2P_FUZZ_TRANSPORT_BOUNDARY";

/// Operations of the transport boundary target. Peer bytes are taken modulo the peer count.
#[derive(Clone, Debug, Arbitrary)]
pub enum Operation {
    /// Send a valid payload from one peer to some of the others.
    Send { from: u8, recipients: u8, size: u16 },
    /// Read one message, waiting up to `MAX_SLEEP_DURATION_MS` ms, at every running peer that
    /// expects one and is not paused.
    Receive,
    /// Send up to `MAX_BURST` valid payloads from one peer to another, one after the other.
    /// With `wait`, a send its sender's quota refuses waits until the retry time and is
    /// checked again; otherwise it is skipped.
    Burst {
        from: u8,
        to: u8,
        count: u8,
        size: u16,
        wait: bool,
    },
    /// Stop reading a peer's channel for up to `MAX_PAUSE_STEPS` tenths of a second.
    Pause { peer: u8, tenths: u8 },
    /// Send an invalid payload from the Byzantine peer to some honest peers.
    Junk { recipients: u8, size: u16 },
    /// Make an honest peer block the Byzantine peer. `peer` indexes the honest peers.
    Block { peer: u8 },
    /// Dial an honest peer's listener from the Byzantine peer's machine and write random bytes
    /// without a handshake. With `hold`, keep the connection open until the heal. `to` indexes
    /// the honest peers.
    Garbage { to: u8, size: u16, hold: bool },
}

/// Input of the transport boundary target.
#[derive(Debug)]
pub struct FuzzInput {
    /// Seed of the runtime.
    pub seed: u64,
    /// Length is in the range `[1, MAX_OPERATIONS]`.
    pub operations: Vec<Operation>,
    /// In the range `[MIN_PEERS, MAX_PEERS]`; peer `peers / 2` is Byzantine.
    pub peers: u8,
    /// Index into `MAILBOX_SIZES`.
    pub mailbox: u8,
    /// Index into `SOCKET_BUFFERS`.
    pub buffer: u8,
    /// The peer, modulo the peer count, whose channel quota is `SLOW_QUOTA`.
    pub slow: Option<u8>,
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
        let slow = u.arbitrary()?;
        let count = u.int_in_range(1..=MAX_OPERATIONS)?;
        let operations = (0..count)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<_>>()?;
        Ok(Self {
            seed,
            operations,
            peers,
            mailbox,
            buffer,
            slow,
            plan,
        })
    }
}

/// Returns a payload of `HEADER + body` bytes: the low bytes of `sequence`, the tag, then
/// `body` bytes from `fill`.
fn payload(sequence: u32, valid: bool, body: usize, fill: impl FnOnce(&mut [u8])) -> IoBuf {
    let mut bytes = vec![0u8; HEADER + body];
    bytes[..SEQUENCE_SIZE].copy_from_slice(&sequence.to_le_bytes());
    fill(&mut bytes[SEQUENCE_SIZE..]);
    if valid {
        bytes[SEQUENCE_SIZE] = VALID;
    } else if bytes[SEQUENCE_SIZE] == VALID {
        bytes[SEQUENCE_SIZE] = !VALID;
    }
    IoBuf::from(bytes)
}

/// The sequence number a payload of the run starts with.
fn sequence_of(message: &IoBuf) -> u32 {
    let bytes = message.as_ref();
    u32::from_le_bytes(
        bytes[..SEQUENCE_SIZE]
            .try_into()
            .expect("payloads hold a header"),
    )
}

/// Whether the honest application accepts `message`.
fn is_valid(message: &IoBuf) -> bool {
    message.len() >= HEADER && message.as_ref()[SEQUENCE_SIZE] == VALID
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
    /// Messages read and matched.
    pub delivered: usize,
    /// Invalid payloads the Byzantine peer's sender accepted, per recipient.
    pub junk: usize,
    /// Blocks the applications asked for.
    pub blocks: usize,
    /// Blocks whose isolation cut-off was set.
    pub isolated: usize,
    /// Isolated blocks whose connection the harness witnessed first.
    pub witnessed: usize,
    /// Raw connections that wrote their bytes.
    pub garbage: usize,
    /// Sends that waited for their sender's retry time.
    pub retries: usize,
    /// Sends the sender's quota refused that did not wait.
    pub refused: usize,
    /// Ordered pairs the recovery check judged.
    pub judged_pairs: usize,
    /// Time from the heal until the last judged pair delivered a fresh message.
    pub recovery: Duration,
}

/// Harness-side faults that controls plant.
#[derive(Clone, Copy, Debug, Default)]
struct Plant {
    /// An honest application blocks the sender of the first valid payload it reads.
    block_valid_sender: bool,
    /// A restarted network registers no peer set, so it never connects again.
    restart_without_peers: bool,
    /// A restart keeps the restarted peer's isolation cut-offs.
    keep_cutoffs_at_restart: bool,
    /// A waiting send checks its sender half a refill interval before the retry time.
    early_retry: bool,
    /// The harness forgets each block request it makes.
    forget_block_requests: bool,
    /// A block request reaches the harness's records but not the network.
    skip_block_calls: bool,
    /// The harness queues no message it sends.
    skip_expectations: bool,
    /// The harness does not wait for a requested block to be reported.
    assume_reported: bool,
    /// A refused check may return a retry time at most half a refill interval later.
    tight_retry_bound: bool,
    /// The heal stops the Byzantine peer's network but keeps it as running.
    stop_byzantine_at_heal: bool,
    /// The run sleeps past its cap after the recovery check.
    overrun: bool,
}

type Network = PeerNetwork<
    <Lookup as NetworkScheme>::Sender,
    <Lookup as NetworkScheme>::Receiver,
    <Lookup as NetworkScheme>::Oracle,
>;

/// A message one peer's receiver returned, or its error, with the peer.
type Read = (usize, ReadResult);

/// What one peer's receiver returned.
type ReadResult = Result<
    commonware_p2p::Message<ed25519::PublicKey>,
    <<Lookup as NetworkScheme>::Receiver as commonware_p2p::Receiver>::Error,
>;

/// One machine and the peer network on it, while it runs.
struct Machine {
    host: Host,
    /// Crashes so far.
    epoch: u32,
    quota: Quota,
    network: Option<Network>,
    /// The blocked sets the running network reports.
    subscription: Option<BlockedSubscription<ed25519::PublicKey>>,
    /// The latest blocked set the running network reported.
    blocked: Set<ed25519::PublicKey>,
    /// Peers the application asked the running network to block.
    requested: BTreeSet<PeerId>,
    /// Until when the application does not read its channel.
    paused_until: SystemTime,
}

/// The peers of a run, their machines and the oracles' state.
struct Cluster {
    world: World,
    network: Oracle,
    topology: Arc<Topology>,
    machines: Vec<Machine>,
    mailbox: NonZeroUsize,
    expected: Expectations,
    faults: Faults,
    /// For each `(blocker, blocked)` pair, the first sequence number the blocked peer may no
    /// longer deliver to the blocker.
    cutoffs: BTreeMap<(PeerId, PeerId), u32>,
    /// `(blocker, blocked)` pairs whose block an application asked for and [Cluster::block] has
    /// not carried out yet.
    queued: VecDeque<(PeerId, PeerId)>,
    /// Messages each `(sender, recipient)` pair's sender accepted.
    accepted: BTreeMap<(PeerId, PeerId), usize>,
    /// Raw connections held open until the heal.
    held: Vec<(
        commonware_runtime::SinkOf<Context>,
        commonware_runtime::StreamOf<Context>,
    )>,
    /// Sequence number of the next payload.
    sequence: u32,
    report: Report,
    plant: Plant,
}

impl Cluster {
    async fn new(mut world: World, input: &FuzzInput, plant: Plant) -> Self {
        let network = world.network();
        let peers = input.peers as usize;
        let slow = input.slow.map(|slow| slow as usize % peers);
        let mut infos = Vec::new();
        let mut pk_to_id = HashMap::new();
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
            machines.push(Machine {
                host: world.host(host_ip(id)),
                epoch: 0,
                quota: Quota::per_second(NZU32!(rate)),
                network: None,
                subscription: None,
                blocked: Set::default(),
                requested: BTreeSet::new(),
                paused_until: SystemTime::UNIX_EPOCH,
            });
        }
        let topology = Arc::new(Topology {
            peers: infos,
            base_port: BASE_PORT,
            tracked_peer_sets: TRACKED_PEER_SETS,
            pk_to_id,
        });
        let mailbox = MAILBOX_SIZES[input.mailbox as usize % MAILBOX_SIZES.len()];
        let mut cluster = Self {
            world,
            network,
            topology,
            machines,
            mailbox: NonZeroUsize::new(mailbox).expect("mailbox sizes are positive"),
            expected: Expectations::default(),
            faults: Faults::default(),
            cutoffs: BTreeMap::new(),
            queued: VecDeque::new(),
            accepted: BTreeMap::new(),
            held: Vec::new(),
            sequence: 0,
            report: Report::default(),
            plant,
        };
        for id in 0..peers {
            let context = cluster.machines[id].host.context();
            cluster.start(id, context).await;
        }
        // Lets every network bind its listener before the first operation.
        cluster.world.sleep(STARTUP).await;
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
            .filter(|&id| self.honest(id))
            .collect()
    }

    fn honest(&self, id: PeerId) -> bool {
        id != self.byzantine()
    }

    fn name(&self, id: PeerId) -> ed25519::PublicKey {
        self.topology.peers[id as usize].public_key.clone()
    }

    fn ips(&self) -> Vec<IpAddr> {
        self.machines
            .iter()
            .map(|machine| machine.host.ip())
            .collect()
    }

    async fn start(&mut self, id: usize, context: Context) {
        let config = config(&self.topology.peers, id, self.mailbox);
        let peers = self.peers();
        let context = context.child("peer").with_attribute("id", id);
        let (mut network, mut oracle) = lookup::Network::new(context, config);
        if self.machines[id].epoch == 0 || !self.plant.restart_without_peers {
            let (primary, secondary) = Lookup::split(0, id as PeerId, peers);
            Lookup::register_split(&mut oracle, 0, &self.topology, &primary, &secondary).await;
        }
        let (sender, receiver) = network.register(0, self.machines[id].quota);
        let subscription = oracle.blocked();
        let handle = network.start();
        let machine = &mut self.machines[id];
        machine.network = Some(PeerNetwork {
            sender,
            receiver,
            oracle,
            handle,
        });
        machine.subscription = Some(subscription);
    }

    fn crash(&mut self, id: usize) {
        if self.machines[id].network.is_none() {
            return;
        }
        self.check_blocks();
        self.queued.retain(|&(blocker, _)| blocker as usize != id);
        let machine = &mut self.machines[id];
        machine.host.crash();
        machine.network = None;
        machine.subscription = None;
        machine.blocked = Set::default();
        machine.requested.clear();
        machine.epoch += 1;
        self.report.crashes += 1;
        if !self.plant.keep_cutoffs_at_restart {
            self.cutoffs
                .retain(|&(blocker, _), _| blocker as usize != id);
        }
    }

    async fn restart(&mut self, id: usize) {
        self.crash(id);
        let context = self.machines[id].host.restart();
        self.start(id, context).await;
    }

    /// A payload of `HEADER + body` bytes with the run's next sequence number.
    fn payload(&mut self, valid: bool, body: usize) -> IoBuf {
        let sequence = self.sequence;
        self.sequence += 1;
        let world = &mut self.world;
        payload(sequence, valid, body, |bytes| world.fill(bytes))
    }

    /// Queues `message` for every recipient that `from`'s sender accepted.
    fn expect(
        &mut self,
        from: usize,
        accepted: Vec<ed25519::PublicKey>,
        message: &IoBuf,
        fresh: bool,
    ) -> usize {
        let epoch = self.machines[from].epoch;
        let mut count = 0;
        if self.plant.skip_expectations {
            return count;
        }
        for pk in accepted {
            if let Some(&to) = self.topology.pk_to_id.get(&pk) {
                self.expected
                    .expect(to, from as PeerId, message.clone(), epoch, fresh);
                *self.accepted.entry((from as PeerId, to)).or_default() += 1;
                count += 1;
            }
        }
        count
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
        let Some(network) = self.machines[from].network.as_mut() else {
            return 0;
        };
        // Low priority only, so each pair keeps the order of its messages.
        let accepted = network.sender.send(recipients, message.clone(), false);
        self.expect(from, accepted, &message, fresh)
    }

    /// `count` recipients of a send from `from` among `candidates`, chosen at random.
    fn recipients(
        &mut self,
        mut candidates: Vec<PeerId>,
        count: u8,
    ) -> Recipients<ed25519::PublicKey> {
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

    /// Checks a message `to` read with `INTEGRITY` and `ISOLATION`, and queues the block of its
    /// sender if the application of `to` blocks it. Returns whether the message is a probe.
    fn deliver(&mut self, to: PeerId, sender: &ed25519::PublicKey, message: &IoBuf) -> bool {
        let Some(&from) = self.topology.pk_to_id.get(sender) else {
            panic!(
                "INTEGRITY violated: peer {to} received a message from unknown sender {sender:?}"
            );
        };
        let entry = match self.expected.deliver(to, from, message) {
            Ok(entry) => entry,
            Err(Violation::NoQueue) => {
                panic!(
                    "INTEGRITY violated: no expected messages from sender {from} to receiver {to}"
                )
            }
            Err(Violation::NotQueued) => panic!(
                "INTEGRITY violated: unexpected message from sender {from} to receiver {to}, len {}",
                message.len()
            ),
        };
        self.report.delivered += 1;
        if let Some(&cutoff) = self.cutoffs.get(&(to, from)) {
            let sequence = sequence_of(message);
            assert!(
                sequence < cutoff,
                "ISOLATION violated: delivery after the block: peer {to} received message \
                 {sequence} that peer {from} sent after the block took effect (cut-off {cutoff})"
            );
        }
        if !self.honest(to) {
            return entry.fresh();
        }
        let wrongful = self.plant.block_valid_sender && self.honest(from);
        if wrongful {
            self.plant.block_valid_sender = false;
        }
        if !is_valid(message) || wrongful {
            self.queued.push_back((to, from));
        }
        entry.fresh()
    }

    /// Carries out every block an application asked for, in order, through [Self::block].
    async fn drain_blocks(&mut self) {
        while let Some((blocker, blocked)) = self.queued.pop_front() {
            self.block(blocker, blocked).await;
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

    /// The `BLOCK` oracle over every running peer.
    fn check_blocks(&mut self) {
        for id in 0..self.peers() {
            self.refresh(id);
            let machine = &self.machines[id];
            for name in machine.blocked.iter() {
                let blocked = self.topology.pk_to_id.get(name).copied();
                if let Some(blocked) = blocked {
                    assert!(
                        !self.honest(id as PeerId) || !self.honest(blocked),
                        "BLOCK violated: honest peer {blocked} is blocked by peer {id}"
                    );
                }
                assert!(
                    blocked.is_some_and(|blocked| machine.requested.contains(&blocked)),
                    "BLOCK violated: peer {id} blocks {name:?} without a request"
                );
            }
        }
    }

    /// Asks `blocker`'s network to block `blocked`. Returns whether this is a new request of
    /// the running network.
    fn request_block(&mut self, blocker: PeerId, blocked: PeerId) -> bool {
        let name = self.name(blocked);
        let machine = &mut self.machines[blocker as usize];
        let Some(network) = machine.network.as_mut() else {
            return false;
        };
        if !machine.requested.insert(blocked) {
            return false;
        }
        if !self.plant.skip_block_calls {
            #[allow(clippy::disallowed_methods, reason = "fuzz harness without tracing")]
            network.oracle.block(name);
        }
        if self.plant.forget_block_requests {
            machine.requested.remove(&blocked);
        }
        self.report.blocks += 1;
        true
    }

    /// Waits until `blocker`'s network reports its block of `blocked`, within [BLOCK_BOUND].
    async fn await_report(&mut self, blocker: PeerId, blocked: PeerId) {
        let name = self.name(blocked);
        let deadline = self.world.current() + BLOCK_BOUND;
        loop {
            self.refresh(blocker as usize);
            if self.machines[blocker as usize]
                .blocked
                .position(&name)
                .is_some()
            {
                return;
            }
            assert!(
                self.world.current() < deadline,
                "ISOLATION violated: unreported block: peer {blocker} does not report its block \
                 of peer {blocked} within {BLOCK_BOUND:?}"
            );
            self.world.sleep(BLOCK_POLL).await;
        }
    }

    /// Sends a message from `blocked` to `blocker`, if `blocked` runs. Once the pair's cut-off is
    /// set, `ISOLATION` judges it at `blocker`.
    fn challenge(&mut self, blocker: PeerId, blocked: PeerId) {
        let message = self.payload(true, PROBE_BODY);
        let recipient = self.name(blocker);
        self.submit(blocked as usize, Recipients::One(recipient), message, false);
    }

    /// Witnesses a working connection from `blocked` to `blocker`: `blocked` sends a message to
    /// `blocker` every [PROBE_INTERVAL] until `blocker` reads one of them, or a later message of
    /// `blocked`, within [WITNESS_BOUND]. Returns whether it did.
    async fn witness(&mut self, blocker: PeerId, blocked: PeerId) -> bool {
        let since = self.sequence;
        let deadline = self.world.current() + WITNESS_BOUND;
        while self.machines[blocker as usize].network.is_some()
            && self.machines[blocked as usize].network.is_some()
        {
            self.challenge(blocker, blocked);
            let next = (self.world.current() + PROBE_INTERVAL).min(deadline);
            if self.read_until(blocker, next, Some((blocked, since))).await {
                return true;
            }
            if self.world.current() >= deadline {
                break;
            }
        }
        false
    }

    /// Asks `blocker` to block `blocked` after witnessing their connection, waits until the
    /// network reports the block, and sets the `ISOLATION` cut-off of the pair after
    /// [ISOLATION_GRACE]. Then the blocked peer sends one message to the blocker, which the
    /// harness reads for [CHALLENGE_WAIT] after a witnessed block.
    async fn block(&mut self, blocker: PeerId, blocked: PeerId) {
        let machine = &self.machines[blocker as usize];
        if machine.network.is_none() || machine.requested.contains(&blocked) {
            return;
        }
        let witnessed = self.witness(blocker, blocked).await;
        if !self.request_block(blocker, blocked) {
            return;
        }
        if !self.plant.assume_reported {
            self.await_report(blocker, blocked).await;
        }
        self.check_blocks();
        self.world.sleep(ISOLATION_GRACE).await;
        self.cutoffs.insert((blocker, blocked), self.sequence);
        self.report.isolated += 1;
        self.challenge(blocker, blocked);
        if witnessed {
            self.report.witnessed += 1;
            let deadline = self.world.current() + CHALLENGE_WAIT;
            self.read_until(blocker, deadline, None).await;
        }
    }

    /// The message a receiver of running peer `id` returned. Panics with `RUNNING` if the
    /// channel closed.
    fn received(id: PeerId, result: ReadResult) -> (ed25519::PublicKey, IoBuf) {
        match result {
            Ok(message) => message,
            Err(err) => {
                panic!("RUNNING violated: the channel of running peer {id} closed: {err:?}")
            }
        }
    }

    /// Reads one message at `to` before `deadline`, if `to` runs.
    async fn read_one(
        &mut self,
        to: PeerId,
        deadline: SystemTime,
    ) -> Option<(ed25519::PublicKey, IoBuf)> {
        let network = self.machines[to as usize].network.as_mut()?;
        let timeout = self.world.sleep_until(deadline);
        let result = commonware_macros::select! {
            result = network.receiver.recv() => Some(result),
            _ = timeout => None,
        }?;
        Some(Self::received(to, result))
    }

    /// Reads and checks every message `to` receives before `deadline`. With a `witness` peer and
    /// sequence number, stops at the first message of that peer with at least that number and
    /// returns `true`.
    async fn read_until(
        &mut self,
        to: PeerId,
        deadline: SystemTime,
        witness: Option<(PeerId, u32)>,
    ) -> bool {
        while let Some((sender, message)) = self.read_one(to, deadline).await {
            self.deliver(to, &sender, &message);
            let from = self.topology.pk_to_id[&sender];
            if witness.is_some_and(|(peer, since)| from == peer && sequence_of(&message) >= since) {
                return true;
            }
        }
        false
    }

    /// Reads one message at `to`, if it runs, waiting up to `MAX_SLEEP_DURATION_MS` ms, checks it
    /// and carries out the blocks the application asks for.
    async fn read(&mut self, to: PeerId) {
        let deadline = self.world.current() + Duration::from_millis(MAX_SLEEP_DURATION_MS);
        if let Some((sender, message)) = self.read_one(to, deadline).await {
            self.deliver(to, &sender, &message);
            self.drain_blocks().await;
        }
    }

    /// Sends up to [MAX_BURST] payloads from `from` to `to`, checking the sender before each.
    async fn burst(&mut self, from: usize, to: usize, count: u8, body: usize, wait: bool) {
        let name = self.name(to as PeerId);
        let interval = self.machines[from].quota.replenish_interval();
        for _ in 0..=count % MAX_BURST {
            let message = self.payload(true, body);
            let now = self.world.current();
            let Some(network) = self.machines[from].network.as_mut() else {
                return;
            };
            let checked = match network.sender.check(Recipients::One(name.clone())) {
                Ok(checked) => checked,
                Err(retry) => {
                    let longest = if self.plant.tight_retry_bound {
                        interval / 2
                    } else {
                        interval
                    };
                    assert!(
                        retry > now && retry <= now + longest,
                        "RATE violated: retry time out of range: peer {from} returned {retry:?} \
                         for peer {to} at {now:?}, refill interval {interval:?}"
                    );
                    if !wait {
                        self.report.refused += 1;
                        continue;
                    }
                    self.report.retries += 1;
                    let at = if self.plant.early_retry {
                        retry - interval / 2
                    } else {
                        retry
                    };
                    self.world.sleep_until(at).await;
                    let network = self.machines[from]
                        .network
                        .as_mut()
                        .expect("no fault runs during an operation");
                    let Ok(checked) = network.sender.check(Recipients::One(name.clone())) else {
                        panic!(
                            "RATE violated: still limited at the retry time: peer {from} limits \
                             peer {to} at {retry:?}"
                        );
                    };
                    checked
                }
            };
            let recipients = checked.recipients();
            if checked.send(message.clone(), false).accepted() {
                self.expect(from, recipients, &message, false);
            }
        }
    }

    /// Writes random bytes to `to`'s listener on a raw connection from the Byzantine peer's
    /// machine.
    async fn garbage(&mut self, to: PeerId, size: usize, hold: bool) {
        let byzantine = self.byzantine() as usize;
        if self.machines[byzantine].network.is_none() {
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
            self.held.push((sink, stream));
        }
    }

    async fn operate(&mut self, operation: Operation) {
        let peers = self.peers();
        let byzantine = self.byzantine();
        let honest = self.honest_peers();
        match operation {
            Operation::Send {
                from,
                recipients,
                size,
            } => {
                let from = from as usize % peers;
                if self.machines[from].network.is_none() {
                    return;
                }
                let message = self.payload(true, size as usize % (MAX_BODY + 1));
                let others = (0..peers as PeerId)
                    .filter(|&id| id as usize != from)
                    .collect();
                let recipients = self.recipients(others, recipients);
                self.submit(from, recipients, message, false);
            }
            Operation::Receive => {
                let now = self.world.current();
                for to in self.expected.receivers() {
                    if self.machines[to as usize].paused_until <= now {
                        self.read(to).await;
                    }
                }
            }
            Operation::Burst {
                from,
                to,
                count,
                size,
                wait,
            } => {
                let (from, to) = hosts::pair(from, to, peers);
                if self.machines[from].network.is_some() {
                    let body = size as usize % (MAX_BODY + 1);
                    self.burst(from, to, count, body, wait).await;
                }
            }
            Operation::Pause { peer, tenths } => {
                let machine = &mut self.machines[peer as usize % peers];
                let steps = tenths % (MAX_PAUSE_STEPS + 1);
                machine.paused_until = self.world.current() + PAUSE_STEP * u32::from(steps);
            }
            Operation::Junk { recipients, size } => {
                if self.machines[byzantine as usize].network.is_none() {
                    return;
                }
                let message = self.payload(false, size as usize % (MAX_BODY + 1));
                let recipients = self.recipients(honest, recipients);
                self.report.junk += self.submit(byzantine as usize, recipients, message, false);
            }
            Operation::Block { peer } => {
                let blocker = honest[peer as usize % honest.len()];
                self.block(blocker, byzantine).await;
            }
            Operation::Garbage { to, size, hold } => {
                let to = honest[to as usize % honest.len()];
                self.garbage(to, size as usize % (MAX_GARBAGE + 1), hold)
                    .await;
            }
        }
    }

    async fn fault(&mut self, event: &hosts::FaultEvent) {
        let peers = self.peers();
        match event.fault {
            Fault::Crash { peer } => self.crash(peer as usize % peers),
            Fault::Restart { peer, .. } => self.restart(peer as usize % peers).await,
            fault => {
                let ips = self.ips();
                self.faults.apply(&self.network, &ips, fault);
            }
        }
        self.report.faults += 1;
        self.world.sleep(event.delay).await;
    }

    /// Lifts every fault, restarts every down machine, ends every pause and closes every raw
    /// connection.
    async fn heal(&mut self) {
        let ips = self.ips();
        self.faults.lift(&self.network, &ips, true);
        for id in 0..self.peers() {
            if self.machines[id].network.is_none() {
                self.restart(id).await;
            }
            self.machines[id].paused_until = SystemTime::UNIX_EPOCH;
        }
        self.held.clear();
        if self.plant.stop_byzantine_at_heal
            && let Some(network) = &self.machines[self.byzantine() as usize].network
        {
            network.handle.abort();
        }
    }

    /// Sends a fresh message from every running peer to the peers of `pending` it has not
    /// reached yet, and one message past the cut-off of every block in force.
    fn probe(&mut self, pending: &BTreeSet<(PeerId, PeerId)>) {
        let blocks: Vec<_> = self.cutoffs.keys().copied().collect();
        for (blocker, blocked) in blocks {
            if self.machines[blocker as usize].network.is_some() {
                self.challenge(blocker, blocked);
            }
        }
        for from in 0..self.peers() {
            let targets: Vec<_> = pending
                .iter()
                .filter(|&&(sender, _)| sender as usize == from)
                .map(|&(_, to)| self.name(to))
                .collect();
            if targets.is_empty() {
                continue;
            }
            let message = self.payload(true, PROBE_BODY);
            let recipients = if targets.len() == 1 {
                Recipients::One(targets[0].clone())
            } else {
                Recipients::Some(targets)
            };
            self.submit(from, recipients, message, true);
        }
    }

    /// The `RECOVERY` oracle, run right after [Self::heal]. A block the applications ask for is
    /// carried out through [Self::block], and the time it takes extends the bound. While a block
    /// is in force, the check runs until the bound ends, so the blocked peer's messages keep
    /// testing the block.
    async fn recover(&mut self) {
        let healed = self.world.current();
        let honest = self.honest_peers();
        let mut pending: BTreeSet<(PeerId, PeerId)> = honest
            .iter()
            .flat_map(|&a| honest.iter().map(move |&b| (a, b)))
            .filter(|&(a, b)| a != b)
            .collect();
        let backlog = pending
            .iter()
            .map(|pair| self.accepted.get(pair).copied().unwrap_or_default())
            .max()
            .unwrap_or_default();
        let slowest = self
            .machines
            .iter()
            .map(|machine| machine.quota.replenish_interval())
            .max()
            .expect("a run has peers");
        let bound = recovery_bound(
            &config(&self.topology.peers, 0, self.mailbox),
            self.peers(),
            slowest,
            backlog,
        );
        let total = pending.len();
        self.report.judged_pairs = total;
        let mut deadline = healed + bound;
        let mut blocking = Duration::ZERO;
        let mut next_probe = healed;
        let mut recovered = healed;
        loop {
            self.check_blocks();
            let now = self.world.current();
            if let Some(&(from, to)) = pending.first() {
                assert!(
                    now < deadline,
                    "RECOVERY violated: {} of {total} honest pairs delivered no fresh message \
                     within {bound:?} of the heal and {blocking:?} of blocks, first {from} -> {to}",
                    pending.len(),
                );
            } else if self.cutoffs.is_empty() || now >= deadline {
                break;
            }
            if now >= next_probe {
                self.probe(&pending);
                next_probe = now + PROBE_INTERVAL;
            }
            let wake = self.world.sleep_until(next_probe.min(deadline));
            let reads: Vec<BoxFuture<'_, Read>> = self
                .machines
                .iter_mut()
                .enumerate()
                .filter_map(|(id, machine)| {
                    let network = machine.network.as_mut()?;
                    Some(Box::pin(async move { (id, network.receiver.recv().await) })
                        as BoxFuture<'_, Read>)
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
            let Some((to, result)) = received else {
                continue;
            };
            let to = to as PeerId;
            let (sender, message) = Self::received(to, result);
            let fresh = self.deliver(to, &sender, &message);
            if fresh && pending.remove(&(self.topology.pk_to_id[&sender], to)) {
                recovered = self.world.current();
            }
            if !self.queued.is_empty() {
                let started = self.world.current();
                self.drain_blocks().await;
                let spent = self
                    .world
                    .current()
                    .duration_since(started)
                    .unwrap_or_default();
                blocking += spent;
                deadline += spent;
            }
        }
        self.report.recovery = recovered.duration_since(healed).unwrap_or_default();
    }

    fn finish(mut self) -> Report {
        self.check_blocks();
        self.report.digest = self.world.auditor().state();
        self.report
    }
}

/// The configuration of the network of peer `id` among `peers`.
fn config(
    peers: &[PeerInfo],
    id: usize,
    mailbox: NonZeroUsize,
) -> lookup::Config<Cups<Sake<ed25519::PublicKey>, ChaCha20Poly1305>> {
    let info = &peers[id];
    let names = peers.iter().map(|peer| &peer.public_key);
    let mut config = lookup::Config::recommended(
        handshake(&info.signer, 1),
        NAMESPACE,
        info.address,
        peer_set_limit(names, &info.public_key),
        MAX_MESSAGE_SIZE,
        mailbox,
    );
    config.allow_private_ips = true;
    config.tracked_peer_sets = NZUsize!(1);
    config
}

/// The time after the heal within which every judged pair delivers a fresh message, among
/// `peers` peers whose slowest quota admits one message per `slowest`, when no pair's sender
/// accepted more than `backlog` messages before.
///
/// A pair connects within the reconnect bound of the `lookup_hosts` target: its dialer's
/// attempts with the configured cooldown, dial jitter and timeouts, and one dial period per
/// peer. A socket read or write that started before the heal may hold a connection for one
/// [READ_WRITE_TIMEOUT]. A fresh message may wait behind every message its sender accepted
/// for the recipient before, which the slowest quota admits one per refill interval.
fn recovery_bound<U: commonware_stream::Upgrader>(
    config: &lookup::Config<U>,
    peers: usize,
    slowest: Duration,
    backlog: usize,
) -> Duration {
    hosts::cycle(
        config.peer_connection_cooldown,
        config.dial_timeout.get(),
        config.handshake_timeout.get(),
    ) * RECONNECT_CYCLES
        + config.dial_frequency.get() * peers as u32
        + READ_WRITE_TIMEOUT
        + slowest * (backlog as u32 + 1)
}

/// Most blocks a run waits for, those of the recovery check included: each incarnation of a peer
/// asks for at most one block of each other peer, and a run starts each peer once and restarts
/// at most one peer per fault, at the fault or at the heal.
const MAX_BLOCKS: usize = (MAX_PEERS - 1) * (MAX_PEERS + hosts::MAX_FAULTS);

/// The longest time the steps of a run can take, without the runtime's own cycles: the start,
/// every operation at its longest, every block the run waits for, every fault's delay and the
/// longest recovery check.
fn longest_run() -> Duration {
    let slowest = Quota::per_second(NZU32!(SLOW_QUOTA)).replenish_interval();
    let operation = Duration::from_millis(MAX_SLEEP_DURATION_MS) * MAX_PEERS as u32
        + slowest * u32::from(MAX_BURST)
        + GARBAGE_WAIT * 2;
    let block = WITNESS_BOUND + BLOCK_BOUND + BLOCK_POLL + ISOLATION_GRACE + CHALLENGE_WAIT;
    let delay = *hosts::FAULT_DELAYS.iter().max().expect("delays exist");
    // An operation adds at most one burst to a pair's backlog.
    let backlog = MAX_OPERATIONS * usize::from(MAX_BURST);
    let signer = ed25519::PrivateKey::from_seed(0);
    let peer = PeerInfo {
        public_key: signer.public_key(),
        signer,
        address: address_after(host_ip(0), 0),
    };
    let config = config(&[peer], 0, NZUsize!(1));
    STARTUP
        + operation * MAX_OPERATIONS as u32
        + block * MAX_BLOCKS as u32
        + delay * hosts::MAX_FAULTS as u32
        + recovery_bound(&config, MAX_PEERS, slowest, backlog)
}

/// The simulated time after which a run panics with `runtime timeout`: twice [longest_run],
/// which leaves room for the cycle the runtime adds on each iteration of its event loop.
fn run_cap() -> Duration {
    longest_run() * 2
}

/// The runtime of a run: the input's seed, its socket buffers, [READ_WRITE_TIMEOUT] and
/// [run_cap].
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
            .with_timeout(Some(run_cap())),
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
            cluster.drain_blocks().await;
            cluster.check_blocks();
        }
        for event in events {
            cluster.fault(event).await;
        }
        cluster.heal().await;
        cluster.recover().await;
        if plant.overrun {
            cluster.world.sleep(run_cap()).await;
        }
        cluster.finish()
    })
}

/// Runs one input and returns what it did. Panics on an oracle violation.
pub fn run(input: FuzzInput) -> Report {
    run_planted(input, Plant::default())
}

/// Fuzzing entry point of the `transport_boundary` target.
pub fn fuzz(input: FuzzInput) {
    run(input);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::{FaultEvent, OneWayKind};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    /// The Byzantine peer of the four-peer scripts.
    const BYZANTINE: u8 = 2;

    /// The smallest `at` whose event fires before operation `index` of `operations`.
    fn at(index: usize, operations: usize) -> u8 {
        (0..=u8::MAX)
            .find(|&at| (at as usize * (operations + 1) / 256) == index)
            .expect("every index has a position")
    }

    fn event(index: usize, operations: usize, fault: Fault, delay: Duration) -> FaultEvent {
        FaultEvent {
            at: at(index, operations),
            fault,
            delay,
        }
    }

    /// The second byte that makes [hosts::pair] map `from` to the pair `(from, to)`.
    fn offset(from: u8, to: u8, peers: usize) -> u8 {
        let offset = (to as usize + 2 * peers - from as usize - 1) % peers;
        assert!(offset < peers - 1, "a pair has two peers");
        let offset = offset as u8;
        assert_eq!(
            hosts::pair(from, offset, peers),
            (from as usize, to as usize)
        );
        offset
    }

    /// A run of four peers, peer 2 Byzantine, with the baseline buffers.
    fn input(operations: Vec<Operation>, events: Vec<FaultEvent>) -> FuzzInput {
        FuzzInput {
            seed: 7,
            operations,
            peers: MIN_PEERS as u8,
            mailbox: 0,
            buffer: 0,
            slow: None,
            plan: FaultPlan { events },
        }
    }

    /// A send from `from` to every other peer of a four-peer run.
    fn broadcast(from: u8) -> Operation {
        Operation::Send {
            from,
            recipients: (MIN_PEERS - 1) as u8,
            size: 64,
        }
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
        let input = FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap();
        assert_eq!(input.operations.len(), 1);
        assert!(matches!(input.operations[0], Operation::Send { .. }));
        assert_eq!(input.peers as usize, MIN_PEERS);
        assert_eq!((input.mailbox, input.buffer, input.slow), (0, 0, None));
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
            let input = FuzzInput::arbitrary_take_rest(Unstructured::new(&data)).unwrap();
            assert!((1..=MAX_OPERATIONS).contains(&input.operations.len()));
            assert!((MIN_PEERS..=MAX_PEERS).contains(&(input.peers as usize)));
            assert!((input.mailbox as usize) < MAILBOX_SIZES.len());
            assert!((input.buffer as usize) < SOCKET_BUFFERS.len());
        }
    }

    #[test]
    fn settings_decode_before_the_operations() {
        // The bytes right after the seed choose the settings, whatever the operations take.
        let settings = |tail: &[u8]| {
            let mut data = vec![0u8; 8];
            data.extend([1, 2, 1, 1, 3]);
            data.extend(tail);
            let input = FuzzInput::arbitrary_take_rest(Unstructured::new(&data)).unwrap();
            (input.peers, input.mailbox, input.buffer, input.slow)
        };
        let short = settings(&[]);
        assert_ne!(short, (MIN_PEERS as u8, 0, 0, None));
        assert_eq!(short, settings(&[u8::MAX; 64]));
        assert_eq!(short, settings(&[0x5a; 300]));
    }

    #[test]
    fn payloads_carry_their_sequence_and_tag() {
        // A fill without the valid tag still gives a valid payload.
        let valid = payload(0x0102_0304, true, 7, |bytes| bytes.fill(!VALID));
        assert_eq!(valid.len(), HEADER + 7);
        assert_eq!(sequence_of(&valid), 0x0102_0304);
        assert!(is_valid(&valid));
        assert!(valid.as_ref()[HEADER..].iter().all(|&byte| byte == !VALID));
        // A fill that starts with the valid tag still gives an invalid payload.
        let invalid = payload(9, false, 0, |bytes| bytes.fill(VALID));
        assert_eq!(invalid.len(), HEADER);
        assert_eq!(sequence_of(&invalid), 9);
        assert!(!is_valid(&invalid));
        assert!(!is_valid(&IoBuf::from(vec![VALID; HEADER - 1])));
    }

    #[test]
    fn bursts_exceed_the_fast_quota() {
        let quota = Quota::per_second(NZU32!(QUOTA));
        assert!(u32::from(MAX_BURST) > quota.burst_size().get());
        assert!(MAX_GARBAGE <= SOCKET_BUFFERS.iter().copied().min().unwrap());
        assert!(HEADER + MAX_BODY <= MAX_MESSAGE_SIZE as usize);
    }

    #[test]
    fn byzantine_peer_has_honest_peers_on_both_sides() {
        for peers in MIN_PEERS..=MAX_PEERS {
            let byzantine = peers / 2;
            assert!(byzantine > 0 && byzantine < peers - 1);
        }
        assert_eq!(MIN_PEERS / 2, BYZANTINE as usize);
    }

    #[test]
    fn blocks_outlast_every_run() {
        let signer = ed25519::PrivateKey::from_seed(1);
        let peer = PeerInfo {
            public_key: signer.public_key(),
            signer,
            address: address_after(host_ip(0), 0),
        };
        let config = config(&[peer], 0, NZUsize!(1));
        assert!(config.block_duration > run_cap());
    }

    #[test]
    fn empty_input_runs_the_fault_free_baseline() {
        run(FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).unwrap());
    }

    #[test]
    fn runs_repeat() {
        let operations = vec![
            broadcast(0),
            Operation::Junk {
                recipients: 3,
                size: 8,
            },
            Operation::Burst {
                from: 1,
                to: 2,
                count: 20,
                size: 100,
                wait: true,
            },
            Operation::Receive,
            Operation::Garbage {
                to: 1,
                size: 40,
                hold: true,
            },
        ];
        let events = vec![event(
            2,
            operations.len(),
            Fault::Restart {
                peer: 3,
                new_port: false,
            },
            Duration::from_secs(1),
        )];
        let first = run(input(operations.clone(), events.clone()));
        assert_eq!(first, run(input(operations, events)));
    }

    /// Regime 1: abrupt reconnects. Peers crash and restart between sends, and every honest
    /// pair delivers again after the heal.
    fn reconnects() -> FuzzInput {
        let mut operations = Vec::new();
        for _ in 0..4 {
            operations.extend([broadcast(0), broadcast(1), broadcast(3), Operation::Receive]);
        }
        let n = operations.len();
        let events = vec![
            event(
                4,
                n,
                Fault::Restart {
                    peer: 1,
                    new_port: true,
                },
                Duration::ZERO,
            ),
            event(8, n, Fault::Crash { peer: 0 }, Duration::from_secs(5)),
            event(
                12,
                n,
                Fault::Restart {
                    peer: 3,
                    new_port: false,
                },
                Duration::from_secs(70),
            ),
        ];
        input(operations, events)
    }

    #[test]
    fn reconnect_resumes_delivery() {
        run(reconnects());
    }

    /// Regime 2: backpressure. Bursts past the quota and the mailboxes reach a paused, slow
    /// peer over small windows and a capped link, and the run recovers after the heal.
    fn backpressure() -> FuzzInput {
        let peers = MIN_PEERS;
        let burst = |from, to, wait| Operation::Burst {
            from,
            to: offset(from, to, peers),
            count: MAX_BURST - 1,
            size: 900,
            wait,
        };
        let operations = vec![
            Operation::Pause {
                peer: 1,
                tenths: 50,
            },
            burst(0, 1, true),
            burst(3, 1, false),
            Operation::Receive,
            burst(1, 0, true),
        ];
        let n = operations.len();
        let events = vec![event(
            1,
            n,
            Fault::LimitBandwidth {
                peer: 1,
                egress: Some(512),
                ingress: Some(512),
            },
            Duration::ZERO,
        )];
        let mut input = input(operations, events);
        input.mailbox = 2;
        input.buffer = 2;
        input.slow = Some(1);
        input
    }

    #[test]
    fn backpressure_recovers() {
        run(backpressure());
    }

    /// Regime 3: blocking and malformed frames among five peers, peer 2 Byzantine. It writes
    /// raw random bytes to two honest listeners, honest peer 4 blocks it directly, and honest
    /// peers that read its invalid payload block it; then the Byzantine peer and honest peer 0
    /// send to all.
    fn byzantine() -> FuzzInput {
        let all = (MAX_PEERS - 1) as u8;
        let send = |from| Operation::Send {
            from,
            recipients: all,
            size: 64,
        };
        let operations = vec![
            Operation::Garbage {
                to: 0,
                size: MAX_GARBAGE as u16,
                hold: true,
            },
            Operation::Garbage {
                to: 1,
                size: 3,
                hold: false,
            },
            // Blocks honest peer 4, which dials the Byzantine peer.
            Operation::Block { peer: 3 },
            Operation::Junk {
                recipients: all,
                size: 10,
            },
            Operation::Receive,
            send(2),
            Operation::Receive,
            send(0),
            Operation::Receive,
        ];
        let n = operations.len();
        // The wait lets the Byzantine peer connect to every honest peer before its invalid
        // payload.
        let events = vec![event(
            3,
            n,
            Fault::Online { peer: 2 },
            Duration::from_secs(5),
        )];
        let mut input = input(operations, events);
        input.peers = MAX_PEERS as u8;
        input
    }

    #[test]
    fn byzantine_peer_is_isolated() {
        run(byzantine());
    }

    /// Regime 4: recovery after temporary faults among honest peers. Partitions, offline peers
    /// and one-way failures heal, and every honest pair delivers again.
    fn temporary_faults() -> FuzzInput {
        let peers = MIN_PEERS;
        let mut operations = Vec::new();
        for _ in 0..4 {
            operations.extend([broadcast(0), broadcast(1), broadcast(3), Operation::Receive]);
        }
        let n = operations.len();
        let events = vec![
            event(
                2,
                n,
                Fault::Partition {
                    a: 0,
                    b: offset(0, 1, peers),
                },
                Duration::from_secs(1),
            ),
            event(
                4,
                n,
                Fault::OneWay {
                    from: 1,
                    to: offset(1, 3, peers),
                    kind: OneWayKind::Blackhole,
                },
                Duration::ZERO,
            ),
            event(
                6,
                n,
                Fault::OneWay {
                    from: 3,
                    to: offset(3, 0, peers),
                    kind: OneWayKind::Fail,
                },
                Duration::ZERO,
            ),
            event(8, n, Fault::Offline { peer: 3 }, Duration::from_secs(20)),
        ];
        input(operations, events)
    }

    #[test]
    fn temporary_faults_heal() {
        run(temporary_faults());
    }

    /// Script of the `BLOCK`, `INTEGRITY` and `RUNNING` controls: honest peers read valid
    /// payloads of each other, here or in the recovery check.
    fn honest_send() -> FuzzInput {
        input(vec![broadcast(0), Operation::Receive], Vec::new())
    }

    #[test]
    fn honest_send_passes_without_a_plant() {
        run(honest_send());
    }

    #[test]
    fn block_fires_on_a_wrongful_block_of_an_honest_peer() {
        let plant = Plant {
            block_valid_sender: true,
            ..Plant::default()
        };
        let message = planted(honest_send(), plant);
        assert!(
            message.starts_with("BLOCK violated: honest peer"),
            "{message}"
        );
    }

    #[test]
    fn integrity_fires_on_an_unsent_message() {
        let plant = Plant {
            skip_expectations: true,
            ..Plant::default()
        };
        let message = planted(honest_send(), plant);
        assert!(message.starts_with("INTEGRITY violated"), "{message}");
    }

    #[test]
    fn running_fires_when_a_network_stops() {
        let plant = Plant {
            stop_byzantine_at_heal: true,
            ..Plant::default()
        };
        let message = planted(honest_send(), plant);
        assert!(message.starts_with("RUNNING violated"), "{message}");
    }

    #[test]
    fn run_cap_fires_on_a_run_past_it() {
        let plant = Plant {
            overrun: true,
            ..Plant::default()
        };
        let message = planted(honest_send(), plant);
        assert!(message.starts_with("runtime timeout"), "{message}");
    }

    /// Script of the controls of a requested block: honest peer 0 blocks the Byzantine peer.
    fn requested_block() -> FuzzInput {
        input(vec![Operation::Block { peer: 0 }], Vec::new())
    }

    #[test]
    fn requested_block_passes_without_a_plant() {
        run(requested_block());
    }

    #[test]
    fn block_fires_on_a_block_without_a_request() {
        let plant = Plant {
            forget_block_requests: true,
            ..Plant::default()
        };
        let message = planted(requested_block(), plant);
        assert!(message.starts_with("BLOCK violated: peer"), "{message}");
    }

    #[test]
    fn isolation_fires_when_a_block_is_never_reported() {
        let plant = Plant {
            skip_block_calls: true,
            ..Plant::default()
        };
        let message = planted(requested_block(), plant);
        assert!(
            message.starts_with("ISOLATION violated: unreported block"),
            "{message}"
        );
    }

    #[test]
    fn isolation_fires_when_a_block_leaves_the_connection_open() {
        let plant = Plant {
            skip_block_calls: true,
            assume_reported: true,
            ..Plant::default()
        };
        let message = planted(requested_block(), plant);
        assert!(
            message.starts_with("ISOLATION violated: delivery after the block"),
            "{message}"
        );
    }

    /// Script of the `RECOVERY` control: a peer restarts.
    fn restart() -> FuzzInput {
        let operations = vec![broadcast(0), Operation::Receive];
        let fault = Fault::Restart {
            peer: 1,
            new_port: false,
        };
        let events = vec![event(1, operations.len(), fault, Duration::ZERO)];
        input(operations, events)
    }

    #[test]
    fn recovery_passes_without_the_plant() {
        run(restart());
    }

    #[test]
    fn recovery_fires_when_a_restarted_peer_never_reconnects() {
        let plant = Plant {
            restart_without_peers: true,
            ..Plant::default()
        };
        let message = planted(restart(), plant);
        assert!(message.starts_with("RECOVERY violated"), "{message}");
    }

    /// Script of the `ISOLATION` control of a restart: peer 0 blocks the Byzantine peer,
    /// restarts, and the Byzantine peer keeps sending to every peer for longer than the
    /// reconnect bound.
    fn block_then_restart() -> FuzzInput {
        let mut operations = vec![Operation::Block { peer: 0 }];
        for _ in 0..24 {
            operations.extend([broadcast(BYZANTINE), Operation::Receive]);
        }
        let n = operations.len();
        let mut events = vec![event(
            1,
            n,
            Fault::Restart {
                peer: 0,
                new_port: false,
            },
            Duration::ZERO,
        )];
        // Waits let the Byzantine peer reconnect between its sends.
        for index in (3..n).step_by(2) {
            events.push(event(
                index,
                n,
                Fault::Online { peer: BYZANTINE },
                Duration::from_secs(20),
            ));
        }
        input(operations, events)
    }

    #[test]
    fn isolation_passes_without_the_plant() {
        run(block_then_restart());
    }

    #[test]
    fn isolation_fires_when_a_restart_keeps_the_cutoff() {
        let plant = Plant {
            keep_cutoffs_at_restart: true,
            ..Plant::default()
        };
        let message = planted(block_then_restart(), plant);
        assert!(
            message.starts_with("ISOLATION violated: delivery after the block"),
            "{message}"
        );
    }

    /// Script of the `ISOLATION` control of the recovery check: peer 0 blocks the Byzantine
    /// peer and crashes after the last operation, so the heal restarts it.
    fn block_then_crash() -> FuzzInput {
        let operations = vec![Operation::Block { peer: 0 }];
        let events = vec![event(1, 1, Fault::Crash { peer: 0 }, Duration::ZERO)];
        input(operations, events)
    }

    #[test]
    fn block_then_crash_passes_without_the_plant() {
        run(block_then_crash());
    }

    #[test]
    fn isolation_fires_after_the_heal_when_a_restart_keeps_the_cutoff() {
        let plant = Plant {
            keep_cutoffs_at_restart: true,
            ..Plant::default()
        };
        let message = planted(block_then_crash(), plant);
        assert!(
            message.starts_with("ISOLATION violated: delivery after the block"),
            "{message}"
        );
    }

    /// Script of the `ISOLATION` controls of the recovery check: the Byzantine peer sends an
    /// invalid payload to every honest peer, and no operation reads it, so the honest peers
    /// read it and block the Byzantine peer during the recovery check. The wait lets the
    /// Byzantine peer connect first.
    fn junk_then_heal() -> FuzzInput {
        let operations = vec![Operation::Junk {
            recipients: (MIN_PEERS - 1) as u8,
            size: 10,
        }];
        let events = vec![event(
            0,
            1,
            Fault::Online { peer: BYZANTINE },
            Duration::from_secs(5),
        )];
        input(operations, events)
    }

    #[test]
    fn junk_then_heal_passes_without_the_plant() {
        run(junk_then_heal());
    }

    #[test]
    fn isolation_fires_when_a_block_of_the_recovery_check_is_never_reported() {
        let plant = Plant {
            skip_block_calls: true,
            ..Plant::default()
        };
        let message = planted(junk_then_heal(), plant);
        assert!(
            message.starts_with("ISOLATION violated: unreported block"),
            "{message}"
        );
    }

    #[test]
    fn isolation_fires_when_a_block_of_the_recovery_check_leaves_the_connection_open() {
        let plant = Plant {
            skip_block_calls: true,
            assume_reported: true,
            ..Plant::default()
        };
        let message = planted(junk_then_heal(), plant);
        assert!(
            message.starts_with("ISOLATION violated: delivery after the block"),
            "{message}"
        );
    }

    /// Script of the `RATE` controls: a burst from peer 0 to peer 1 that waits for its retry
    /// times.
    fn waiting_burst() -> FuzzInput {
        let operations = vec![Operation::Burst {
            from: 0,
            to: offset(0, 1, MIN_PEERS),
            count: MAX_BURST - 1,
            size: 0,
            wait: true,
        }];
        input(operations, Vec::new())
    }

    #[test]
    fn rate_passes_without_the_plant() {
        run(waiting_burst());
    }

    #[test]
    fn rate_fires_when_a_send_checks_before_its_retry_time() {
        let plant = Plant {
            early_retry: true,
            ..Plant::default()
        };
        let message = planted(waiting_burst(), plant);
        assert!(
            message.starts_with("RATE violated: still limited at the retry time"),
            "{message}"
        );
    }

    #[test]
    fn rate_fires_on_a_retry_time_past_its_bound() {
        let plant = Plant {
            tight_retry_bound: true,
            ..Plant::default()
        };
        let message = planted(waiting_burst(), plant);
        assert!(
            message.starts_with("RATE violated: retry time out of range"),
            "{message}"
        );
    }
}
