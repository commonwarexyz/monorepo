//! Checks a staged move of a running `discovery` network from the stock Ed25519 handshake to
//! a multi-configuration [Sake](commonware_stream::sake::Sake), then to ML-DSA-65 keys, through
//! the public API alone.
//!
//! Discovery registers no addresses. A node learns them from address records that other nodes
//! relay. The suite a node tracks for a peer sets the format of that peer's records, as
//! [Records::scheme](commonware_p2p::authenticated::discovery::Records::scheme) gives it:
//!
//! ```text
//!   scheme of the suite   record                         verified under
//!   None                  keyed, signed over address     the key the name is
//!                         and timestamp
//!   Some(scheme)          named, carries the scheme      the suite the set of the
//!                         byte, signed over name,        NamedPeers message registers
//!                         address, timestamp, and        for the name. The message is
//!                         scheme byte                    skipped if that set is not
//!                                                        tracked
//! ```
//!
//! Peers here are named by Ed25519 public keys, so a peer that tracks only suites without a
//! scheme, such as a stock one, verifies every record it accepts under the name alone.
//!
//! Every node that registers a peer set registers the same members under the same suite for each,
//! as both [lookup](commonware_p2p::authenticated::lookup) and discovery require. Nodes may track
//! different set indices during a rollout. Upgraders change node by
//! node, and suites change only at a new peer set. Each node registers the set that names the next
//! keys early, below the set that keeps the current ones. So a node one set behind still accepts
//! the next keys, and connected nodes learn each other's records under them before the set that
//! keeps the current ones is evicted.
//!
//! Six peers hold an Ed25519 key and an ML-DSA-65 key. A joiner holds only an ML-DSA-65 key. Every
//! peer bootstraps from peer 0, and peer 0 from peer 1:
//!
//! ```text
//!   stage  peer sets                    who                    connections
//!   0      0: legacy                    all on stock           legacy
//!   1      1: legacy                    2..5 restart on        legacy
//!                                       Multi
//!   2      1 as before, then            0, then 1, restart     legacy, then current
//!          2: current                   on Multi, then all
//!   3      3: post-quantum,             all                    nothing opens or closes
//!          4: current
//!   4a     5, 6: post-quantum           0..2                   post-quantum among 0..2, the rest
//!                                                              stays current
//!   4b     5, 6: post-quantum           3..5                   post-quantum
//!   5      7: post-quantum, joiner too  all, joiner starts     the joiner reaches everyone
//!   6      8, 9: as 7                   all                    nothing opens or closes
//! ```
//!
//! A restarted node listens on a new port and knows only its bootstrapper, which learns its
//! address from its greeting and relays it. So it must reach its bootstrapper under a suite the
//! bootstrapper accepts, and two peers that bootstrap from each other restart one after the other.

// The helpers serve several test binaries, and this one does not call every one of them.
#[allow(dead_code)]
mod common;

use common::{
    Closed, Recorded, Suite, Used, current_entry, current_suite, legacy_entry, legacy_suite, port,
    post_quantum_entry, post_quantum_suite, rollout, stock, wait_for,
};
use commonware_cryptography::{ChaCha20Poly1305, Signer, ed25519};
use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa65};
use commonware_macros::test_traced;
use commonware_p2p::{
    Manager as _, Receiver as _, Recipients, Sender as _,
    authenticated::discovery::{self, Config, Network, Oracle},
};
use commonware_runtime::{
    Clock, Handle, IoBuf, Metrics as _, Quota, Runner as _, Sink, Spawner as _, Stream,
    Supervisor as _, deterministic,
};
use commonware_stream::{Admission, Entry as _, SakeCups, Upgrader};
use commonware_utils::{
    NZDuration, NZU32, NZUsize, NonEmptyBytes,
    ordered::{Map, Set},
    sync::Mutex,
};
use rand_core::CryptoRng;
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};

const NAMESPACE: &[u8] = b"discovery_rollout";
const MAX_MESSAGE_SIZE: u32 = 1_024;

/// Period at which a connection sends a bit vector.
const GOSSIP: Duration = Duration::from_secs(1);

/// Name of a peer. A suite without a scheme verifies records under the Ed25519 key the name is.
/// A suite with one gives the ML-DSA-65 key that verifies them, and the name is a label for it.
type Name = ed25519::PublicKey;

/// Upgrader of every peer. The stock upgrader holds one Ed25519 configuration and the one a peer
/// moves to adds an ML-DSA-65 configuration.
type Handshake = SakeCups<Name, ChaCha20Poly1305>;

/// Address records an upgrader verified under the key a name is, as (local name, name of the
/// record).
type Keyed<U> = Arc<Mutex<Vec<(<U as Upgrader>::Name, <U as Upgrader>::Name)>>>;

/// Upgrader that records what [Recorded] records, each dial that failed, and each address record
/// it verified, under a suite or under the key a name is.
#[derive(Clone)]
struct Observed<U: Upgrader> {
    recorded: Recorded<U>,
    /// Shared by every connection of one network instance.
    signatures_read: Arc<AtomicBool>,
    /// Dials that failed, as (local name, peer name, suite).
    failed: Used<U>,
    /// Address records verified under a suite, as (local name, name of the record, suite).
    verified: Used<U>,
    /// Address records verified under the key a name is.
    keyed: Keyed<U>,
}

impl<U: Upgrader> Upgrader for Observed<U>
where
    U::Name: Clone + Send + Sync + 'static,
    U::Suite: Clone + Send + Sync + 'static,
{
    const MAX_SIZE: u32 = U::MAX_SIZE;

    type Name = U::Name;
    type Suite = U::Suite;
    type Error = U::Error;
    type Sender<I: Stream, O: Sink> = <Recorded<U> as Upgrader>::Sender<I, O>;
    type Receiver<I: Stream, O: Sink> = <Recorded<U> as Upgrader>::Receiver<I, O>;

    fn name(&self) -> U::Name {
        self.recorded.name()
    }

    fn pairs(own: &U::Suite, peer: &U::Suite) -> bool {
        U::pairs(own, peer)
    }

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: U::Name,
        suite: U::Suite,
        own: Option<U::Suite>,
        stream: I,
        sink: O,
    ) -> Result<(U::Suite, Self::Sender<I, O>, Self::Receiver<I, O>), U::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        let local = self.recorded.name();
        let result = self
            .recorded
            .dial(
                context,
                namespace,
                max_message_size,
                peer.clone(),
                suite.clone(),
                own,
                stream,
                sink,
            )
            .await;
        if result.is_err() {
            self.failed.lock().push((local, peer, suite));
        }
        result
    }

    async fn listen<C, I, O, B, F>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        stream: I,
        sink: O,
    ) -> Result<
        (
            U::Name,
            U::Suite,
            U::Suite,
            Self::Sender<I, O>,
            Self::Receiver<I, O>,
        ),
        U::Error,
    >
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(U::Name) -> F + Send,
        F: Future<Output = Admission<U::Suite>> + Send,
    {
        self.recorded
            .listen(context, namespace, max_message_size, bouncer, stream, sink)
            .await
    }
}

impl<U: discovery::Upgrader> discovery::HasIdentity for Observed<U>
where
    U::Suite: Clone,
{
    type Identity = Self;

    fn identity(&self) -> &Self {
        self
    }
}

/// Signs and verifies address records as the recorded upgrader does.
impl<U: discovery::Upgrader> discovery::Records<U::Name, U::Suite> for Observed<U>
where
    U::Suite: Clone + Send + Sync + 'static,
{
    fn signatures(&self) -> discovery::Signatures<U::Name> {
        assert!(
            !self.signatures_read.swap(true, Ordering::Relaxed),
            "discovery must reuse the signature formats it read at startup"
        );
        let mut signatures = self.recorded.inner.identity().signatures();
        if let Some((_, verify)) = &mut signatures.keyed {
            let inner = verify.clone();
            let local = self.recorded.name();
            let keyed = self.keyed.clone();
            *verify = Arc::new(move |name, namespace, message, signature| {
                let valid = inner(name, namespace, message, signature);
                if valid {
                    keyed.lock().push((local.clone(), name.clone()));
                }
                valid
            });
        }
        signatures
    }

    fn sign(
        &self,
        suite: &U::Suite,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
    ) -> Option<IoBuf> {
        self.recorded
            .inner
            .identity()
            .sign(suite, namespace, message)
    }

    fn verify(
        &self,
        name: &U::Name,
        suite: &U::Suite,
        namespace: NonEmptyBytes<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let verified = self
            .recorded
            .inner
            .identity()
            .verify(name, suite, namespace, message, signature);
        if verified {
            let entry = (self.recorded.name(), name.clone(), suite.clone());
            self.verified.lock().push(entry);
        }
        verified
    }

    fn scheme(&self, suite: &U::Suite) -> Option<u8> {
        self.recorded.inner.identity().scheme(suite)
    }
}

/// Upgrader a peer runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    /// [stock], with its Ed25519 configuration alone.
    Stock,
    /// [rollout], with an ML-DSA-65 configuration too.
    Multi,
}

/// Running network of one peer.
struct Node {
    oracle: Oracle<Name, Suite>,
    /// Upgrader the node runs, unwrapped. Its handshake makes the entries the node registers
    /// peer sets under.
    upgrader: SakeCups<Name, ChaCha20Poly1305>,
    tasks: Vec<Handle<()>>,
}

/// Peer of the simulated network.
struct Peer {
    name: Name,
    /// `None` for the joiner.
    ed25519: Option<ed25519::PrivateKey>,
    key: ml_dsa::PrivateKey<MlDsa65>,
    level: Level,
    /// Peer set at whose registration the peer last started.
    set: u64,
    port: u16,
    node: Option<Node>,
}

impl Peer {
    const fn address(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.port)
    }
}

/// State shared by every peer of the test.
#[derive(Clone, Default)]
struct World {
    /// Stage that every peer currently broadcasts.
    stage: Arc<AtomicU8>,
    /// Deliveries as (stage, sender, recipient).
    delivered: Arc<Mutex<HashSet<(u8, Name, Name)>>>,
    /// Dials each peer started.
    dialed: Used<Handshake>,
    /// Dials each peer started that failed.
    failed: Used<Handshake>,
    /// Address records each peer verified under a suite.
    verified: Used<Handshake>,
    /// Address records each peer verified under the key a name is.
    keyed: Keyed<Handshake>,
    used: Used<Handshake>,
    closed: Closed<Handshake>,
}

impl World {
    /// Returns the number of handshakes completed and connections closed.
    fn activity(&self) -> [usize; 2] {
        [self.used.lock().len(), self.closed.lock().len()]
    }
}

/// Starts a `discovery` network on `upgrader` at `port`, bootstrapping from `bootstrapper`. It
/// broadcasts the current stage and records every delivery.
fn launch<U>(
    context: deterministic::Context,
    world: &World,
    upgrader: U,
    port: u16,
    bootstrapper: (Name, SocketAddr, U::Suite),
) -> (Oracle<Name, U::Suite>, Vec<Handle<()>>)
where
    U: discovery::Upgrader<Name = Name>,
    U::Suite: discovery::Suite,
{
    // Start the network.
    let name = upgrader.name();
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let mut config = Config::local(
        upgrader,
        NAMESPACE,
        address,
        address,
        vec![(bootstrapper.0, bootstrapper.1.into(), bootstrapper.2)],
        NZUsize!(8),
        MAX_MESSAGE_SIZE,
        NZUsize!(1_000),
    );
    config.peer_connection_cooldown = Duration::from_millis(250);
    config.allowed_handshake_rate_per_ip = Quota::per_second(NZU32!(128));
    config.allowed_handshake_rate_per_subnet = Quota::per_second(NZU32!(256));
    config.dial_frequency = NZDuration!(Duration::from_millis(200));
    config.gossip_bit_vec_frequency = NZDuration!(GOSSIP);
    let (mut network, oracle) = Network::new(context.child("network"), config);
    let (mut sender, mut receiver) = network.register(0, Quota::per_second(NZU32!(100)));
    let network = network.start();

    // Broadcast the current stage until stopped.
    let stage = world.stage.clone();
    let broadcaster = context
        .child("broadcaster")
        .spawn(move |context| async move {
            loop {
                let message = vec![stage.load(Ordering::Relaxed)];
                let _ = sender.send(Recipients::All, message, true);
                context.sleep(Duration::from_millis(100)).await;
            }
        });

    // Record the stage and sender of every message received.
    let delivered = world.delivered.clone();
    let recorder = context.child("recorder").spawn(move |_| async move {
        while let Ok((from, message)) = receiver.recv().await {
            let stage = message.as_ref()[0];
            delivered.lock().insert((stage, from, name.clone()));
        }
    });
    (oracle, vec![network, broadcaster, recorder])
}

/// Starts the peer at `index` on the upgrader its level calls for, on the port of peer set `set`.
/// Peer 0 bootstraps from peer 1 and every other peer from peer 0, at its current address. A peer
/// started from set 7 on reaches its bootstrapper under the post-quantum suite and any other under
/// the legacy suite.
fn start(
    context: &deterministic::Context,
    world: &World,
    peers: &mut [Peer],
    index: usize,
    set: u64,
) {
    let bootstrapper = &peers[if index == 0 { 1 } else { 0 }];
    let bootstrapper = (
        bootstrapper.name.clone(),
        bootstrapper.address(),
        if set >= 7 {
            post_quantum_suite(bootstrapper.key.public_key())
        } else {
            legacy_suite()
        },
    );
    let peer = &mut peers[index];
    peer.set = set;
    peer.port = port(set, index);
    let context = context
        .child("peer")
        .with_attribute("index", index)
        .with_attribute("set", set);
    let inner = match peer.level {
        Level::Stock => stock(
            peer.ed25519
                .clone()
                .expect("stock peer must have an Ed25519 key"),
        ),
        Level::Multi => rollout(peer.name.clone(), peer.ed25519.clone(), peer.key.clone()),
    };
    let signatures_read = Arc::new(AtomicBool::new(false));
    let upgrader = Observed {
        signatures_read: signatures_read.clone(),
        recorded: Recorded {
            inner: inner.clone(),
            dialed: world.dialed.clone(),
            used: world.used.clone(),
            closed: world.closed.clone(),
        },
        failed: world.failed.clone(),
        verified: world.verified.clone(),
        keyed: world.keyed.clone(),
    };
    let (oracle, tasks) = launch(context, world, upgrader, peer.port, bootstrapper);
    assert!(
        signatures_read.load(Ordering::Relaxed),
        "discovery must know the signature formats before the first peer set"
    );
    peer.node = Some(Node {
        oracle,
        upgrader: inner,
        tasks,
    });
}

/// Stops the peer at `index` and starts it again on `level`, on the port of peer set `set`.
fn restart(
    context: &deterministic::Context,
    world: &World,
    peers: &mut [Peer],
    index: usize,
    level: Level,
    set: u64,
) {
    let node = peers[index].node.take().expect("peer must be running");
    for task in node.tasks {
        task.abort();
    }
    peers[index].level = level;
    start(context, world, peers, index, set);
}

/// Returns the peers that peer set `set` names: the joiner from set 7 on.
fn members(peers: &[Peer], set: u64) -> Vec<usize> {
    let count = if set >= 7 { 7 } else { 6 };
    (0..count.min(peers.len())).collect()
}

/// Registers peer set `set` with the peer at `index`, with the members every node registers for
/// it, under the entry every node registers it under:
///
/// ```text
///   set           entry
///   0, 1          legacy
///   2, 4          current
///   3, 5 and up   post-quantum
/// ```
fn register(peers: &mut [Peer], index: usize, set: u64) {
    let members: Vec<_> = members(peers, set)
        .into_iter()
        .map(|peer| (peers[peer].name.clone(), peers[peer].key.public_key()))
        .collect();
    let node = peers[index].node.as_mut().expect("peer must be running");
    let names = || Set::from_iter_dedup(members.iter().map(|(name, _)| name.clone()));
    let _ = match set {
        0 | 1 => node
            .oracle
            .track(set, legacy_entry(&node.upgrader).peers(names())),
        2 | 4 => node
            .oracle
            .track(set, current_entry(&node.upgrader).peers(names())),
        _ => node.oracle.track(
            set,
            post_quantum_entry(&node.upgrader).peers(Map::from_iter_dedup(members)),
        ),
    };
}

/// Registers peer set `set` with each peer in `indices`.
fn track(peers: &mut [Peer], indices: impl IntoIterator<Item = usize>, set: u64) {
    for index in indices {
        register(peers, index, set);
    }
}

/// Returns the peers that are running.
fn running(peers: &[Peer]) -> Vec<usize> {
    (0..peers.len())
        .filter(|&index| peers[index].node.is_some())
        .collect()
}

/// Starts broadcasting `stage` and waits until every running peer has received it from every
/// other.
async fn settle(context: &deterministic::Context, world: &World, peers: &[Peer], stage: u8) {
    world.stage.store(stage, Ordering::Relaxed);
    let names: Vec<_> = running(peers)
        .into_iter()
        .map(|index| peers[index].name.clone())
        .collect();
    loop {
        let complete = {
            let delivered = world.delivered.lock();
            names.iter().all(|from| {
                names
                    .iter()
                    .all(|to| from == to || delivered.contains(&(stage, from.clone(), to.clone())))
            })
        };
        if complete {
            return;
        }
        context.sleep(Duration::from_millis(100)).await;
    }
}

/// Returns the index of the peer named `name`.
fn index(peers: &[Peer], name: &Name) -> usize {
    peers
        .iter()
        .position(|peer| peer.name == *name)
        .expect("every name must be a peer's")
}

/// Returns whether `log` holds an entry of the peer at `local` about the peer at `peer` under
/// `suite`.
fn logged(
    log: &[(Name, Name, Suite)],
    names: &[Name],
    local: usize,
    peer: usize,
    suite: &Suite,
) -> bool {
    log.iter()
        .any(|(l, p, s)| *l == names[local] && *p == names[peer] && s == suite)
}

/// Checks every handshake a peer completed from log position `since`. Each ran under the suite
/// `expect` gives its pair, and none completed for a pair it gives none. Each peer in `started`
/// completed one with every other running peer.
fn check(
    world: &World,
    peers: &[Peer],
    since: usize,
    started: &[usize],
    expect: impl Fn(usize, usize) -> Option<Suite>,
) {
    let used = world.used.lock();
    for (local, peer, suite) in &used[since..] {
        let (local, peer) = (index(peers, local), index(peers, peer));
        assert_eq!(
            Some(suite),
            expect(local, peer).as_ref(),
            "peer {local} must not complete this handshake with peer {peer}"
        );
    }
    for &local in started {
        for peer in running(peers) {
            if peer == local {
                continue;
            }
            let (a, b) = (&peers[local].name, &peers[peer].name);
            assert!(
                used[since..].iter().any(|(l, p, _)| l == a && p == b),
                "peer {local} must connect to peer {peer}"
            );
        }
    }
}

/// Lets several gossip periods pass and checks that no handshake completed and no connection
/// closed meanwhile.
async fn quiet(context: &deterministic::Context, world: &World) {
    let before = world.activity();
    context.sleep(GOSSIP * 5).await;
    assert_eq!(world.activity(), before, "no connection may open or close");
}

/// Number of messages each running peer received from each other, keyed by the receiver, the
/// peer set it started at, and the sender.
type Counts = HashMap<(usize, u64, usize), u64>;

/// Returns the number of messages of kind `message` each running peer received from each other,
/// read from the metrics of the runtime.
fn received(context: &deterministic::Context, peers: &[Peer], message: &str) -> Counts {
    let mut counts = Counts::new();
    let kind = format!("message=\"{message}\"");
    for line in context.encode().lines() {
        if !line.contains("messages_received_total") || !line.contains(&kind) {
            continue;
        }
        let receiver = (0..peers.len()).find(|&index| {
            line.contains(&format!("index=\"{index}\""))
                && line.contains(&format!("set=\"{}\"", peers[index].set))
        });
        let sender = peers
            .iter()
            .position(|peer| line.contains(&format!("peer=\"{}\"", peer.name)));
        let count = line
            .split_whitespace()
            .last()
            .and_then(|count| count.parse::<u64>().ok());
        if let (Some(receiver), Some(sender), Some(count)) = (receiver, sender, count) {
            *counts
                .entry((receiver, peers[receiver].set, sender))
                .or_default() += count;
        }
    }
    counts
}

/// Returns the number of messages `counts` holds that the peers in `receivers` received from the
/// peers in `senders`.
fn total(counts: &Counts, receivers: &[usize], senders: &[usize]) -> u64 {
    counts
        .iter()
        .filter(|((receiver, _, sender), _)| {
            receivers.contains(receiver) && senders.contains(sender)
        })
        .map(|(_, count)| count)
        .sum()
}

/// Returns the greetings each running peer received from each other since the greeting counts
/// `before` were read, as (receiver, sender, count). Each connection carries one greeting each
/// way, and a handshake that the listener refuses afterwards carries none.
fn greetings(
    context: &deterministic::Context,
    peers: &[Peer],
    before: &Counts,
) -> Vec<(usize, usize, u64)> {
    let after = received(context, peers, "greeting");
    let mut counts = Vec::new();
    for local in running(peers) {
        for peer in running(peers) {
            if local == peer {
                continue;
            }
            let key = (local, peers[local].set, peer);
            let count = after.get(&key).copied().unwrap_or_default()
                - before.get(&key).copied().unwrap_or_default();
            counts.push((local, peer, count));
        }
    }
    counts
}

/// Checks the connections that came up since the greeting counts `before` were read: each pair
/// of running peers that `opened` selects received exactly one more greeting each way, and every
/// other pair none.
fn check_opened(
    context: &deterministic::Context,
    peers: &[Peer],
    before: &Counts,
    opened: impl Fn(usize, usize) -> bool,
) {
    for (local, peer, count) in greetings(context, peers, before) {
        let expected = u64::from(opened(local, peer));
        assert_eq!(
            count, expected,
            "peer {local} must open {expected} connections with peer {peer}"
        );
    }
}

/// Checks the connections that came up since the greeting counts `before` were read, for a stage
/// in which a pair may connect more than once ([replace]): each pair of running peers that
/// `opened` selects received at least one more greeting each way, and every other pair none.
fn check_reopened(
    context: &deterministic::Context,
    peers: &[Peer],
    before: &Counts,
    opened: impl Fn(usize, usize) -> bool,
) {
    for (local, peer, count) in greetings(context, peers, before) {
        if opened(local, peer) {
            assert!(
                count > 0,
                "peer {local} must open a connection with peer {peer}"
            );
        } else {
            assert_eq!(
                count, 0,
                "peer {local} must open no connection with peer {peer}"
            );
        }
    }
}

/// Returns the connections that closed from log position `closes`, as (local, peer, suite).
fn closed_since(world: &World, names: &[Name], closes: usize) -> Vec<(usize, usize, Suite)> {
    let position = |name: &Name| names.iter().position(|n| n == name).unwrap();
    world.closed.lock()[closes..]
        .iter()
        .map(|(local, peer, suite, _)| (position(local), position(peer), suite.clone()))
        .collect()
}

/// Checks that each running peer holds one connection to every other, counted from the
/// handshakes and closes.
fn one_connection(world: &World, peers: &[Peer]) {
    let running = running(peers);
    for &a in &running {
        for &b in &running {
            if a == b {
                continue;
            }
            let (a_name, b_name) = (&peers[a].name, &peers[b].name);
            let pair = |local: &Name, peer: &Name| local == a_name && peer == b_name;
            let opened = world
                .used
                .lock()
                .iter()
                .filter(|(l, p, _)| pair(l, p))
                .count();
            let shut = world
                .closed
                .lock()
                .iter()
                .filter(|(l, p, _, _)| pair(l, p))
                .count();
            assert_eq!(
                opened - shut,
                1,
                "peer {a} must hold one connection to peer {b}"
            );
        }
    }
}

/// Returns the suites of the connections the peer named `local` holds open with the peer named
/// `peer`, counted from the handshakes and closes.
fn open(world: &World, local: &Name, peer: &Name) -> Vec<Suite> {
    let mut open: Vec<Suite> = world
        .used
        .lock()
        .iter()
        .filter(|(l, p, _)| l == local && p == peer)
        .map(|(_, _, suite)| suite.clone())
        .collect();
    for (_, _, suite, _) in world
        .closed
        .lock()
        .iter()
        .filter(|(l, p, _, _)| l == local && p == peer)
    {
        let position = open
            .iter()
            .position(|s| s == suite)
            .expect("a connection must open before it closes");
        open.remove(position);
    }
    open
}

/// Waits until each pair that `moving` selects holds one connection at each end, under the suite
/// `new` gives the peer, and checks the move from handshake log position `since` and closed log
/// position `closes`.
///
/// Each moving pair moves from the `old` suite to its new one. Two ends that dial each other at
/// once may both lose their connections, and each failed dial moves on to the next pair, so a pair
/// may first connect again under `old`, which both ends still track, and then move:
///
/// ```text
///   A --old-- B    A and B dial a replacement at once. A installs its own, B refuses it
///   A       B      A closes old once its replacement is up, and the replacement closes
///   A --old-- B    the next dial runs under the next pair, old
///   A --new-- B    and is replaced
/// ```
///
/// So each handshake of a moving pair ran under `old` or the new suite, and no other pair
/// completed one or closed a connection. No connection under another suite closed. A connection
/// under `old` closed at its first end only after that end completed a handshake under the new
/// suite, and at its second end only after either end did.
async fn replace(
    context: &deterministic::Context,
    world: &World,
    names: &[Name],
    (since, closes): (usize, usize),
    old: &Suite,
    new: impl Fn(usize) -> Suite,
    moving: impl Fn(usize, usize) -> bool,
) {
    // Wait for the end state.
    let ends: Vec<_> = (0..names.len())
        .flat_map(|a| (0..names.len()).map(move |b| (a, b)))
        .filter(|&(a, b)| a != b && moving(a, b))
        .collect();
    wait_for(
        context,
        "each moving pair must hold one connection under the new suite",
        || {
            ends.iter()
                .all(|&(a, b)| open(world, &names[a], &names[b]) == [new(b)])
        },
    )
    .await;

    // Check every handshake.
    let position = |name: &Name| names.iter().position(|n| n == name).unwrap();
    let used = world.used.lock();
    for (local, peer, suite) in &used[since..] {
        let (local, peer) = (position(local), position(peer));
        assert!(
            moving(local, peer),
            "peer {local} must complete no handshake with peer {peer}"
        );
        assert!(
            suite == old || *suite == new(peer),
            "peer {local} must complete no handshake with peer {peer} under another suite"
        );
    }

    // Check every close.
    let closed = &world.closed.lock()[closes..];
    for (index, (local, peer, suite, completed)) in closed.iter().enumerate() {
        let (l, p) = (position(local), position(peer));
        assert!(
            moving(l, p),
            "peer {l} must keep its connection to peer {p}"
        );
        assert!(
            suite == old || *suite == new(p),
            "peer {l} must close no connection to peer {p} under another suite"
        );
        if suite != old {
            continue;
        }
        let count = |a: &Name, b: &Name| {
            closed[..index]
                .iter()
                .filter(|(l, p, s, _)| l == a && p == b && s == old)
                .count()
        };
        let replaced = |from: &Name, to: &Name| {
            used[since..*completed]
                .iter()
                .any(|(l, p, s)| l == from && p == to && *s == new(position(to)))
        };
        if count(peer, local) <= count(local, peer) {
            assert!(
                replaced(local, peer),
                "peer {l} must close first only after its handshake under the new suite"
            );
        } else {
            assert!(
                replaced(local, peer) || replaced(peer, local),
                "peer {l} must close only after a handshake under the new suite"
            );
        }
    }
}

/// Runs the staged rollout of the module documentation on a running network and checks each
/// stage. Messages flow between every pair of running peers. No handshake completes for a pair the
/// stage leaves alone, and no connection of such a pair closes. Each pair ends the stage with one
/// connection, under the suite the stage expects for it.
///
/// A stage that restarts or starts peers expects one suite per pair. Each handshake runs under it,
/// and each pair that should open a connection opens exactly one, as greetings count them. A stage
/// that moves pairs to a new suite may first reconnect a pair under the old one when two dials
/// cross ([replace]). Each connection under the old suite is followed by its replacement, and
/// closes only after a handshake under the new suite. Quiet stages open and close nothing.
#[test_traced]
fn staged_rollout_keeps_peers_connected() {
    deterministic::Runner::timed(Duration::from_secs(600)).start(|context| async move {
        // Peers 0 to 5 hold an Ed25519 key and are named by it. The joiner, peer 6, holds an
        // ML-DSA-65 key alone. Its name is an Ed25519 public key whose private key no peer holds,
        // a label for its ML-DSA-65 key.
        let world = World::default();
        let mut peers: Vec<Peer> = (0..7u64)
            .map(|seed| {
                let index = usize::try_from(seed).unwrap();
                let ed25519 = (seed < 6).then(|| ed25519::PrivateKey::from_seed(seed));
                let name = ed25519.as_ref().map_or_else(
                    || ed25519::PrivateKey::from_seed(1_000).public_key(),
                    |key| key.public_key(),
                );
                Peer {
                    name,
                    ed25519,
                    key: ml_dsa::PrivateKey::<MlDsa65>::from_seed(seed),
                    level: if seed < 6 { Level::Stock } else { Level::Multi },
                    set: 0,
                    port: port(0, index),
                    node: None,
                }
            })
            .collect();
        let names: Vec<_> = peers.iter().map(|peer| peer.name.clone()).collect();
        let keys: Vec<_> = peers.iter().map(|peer| peer.key.public_key()).collect();
        let post_quantum = |peer: usize| post_quantum_suite(keys[peer].clone());
        let log = || (world.used.lock().len(), world.closed.lock().len());

        // Stage 0: peers 0 to 5 start on the stock upgrader and register set 0 under the legacy
        // suite.
        for index in [1, 0, 2, 3, 4, 5] {
            start(&context, &world, &mut peers, index, 0);
        }
        track(&mut peers, 0..6, 0);
        settle(&context, &world, &peers, 0).await;
        check_opened(&context, &peers, &Counts::new(), |_, _| true);
        one_connection(&world, &peers);
        assert_eq!(
            total(
                &received(&context, &peers, "named_peers"),
                &[0, 1, 2, 3, 4, 5],
                &[0, 1, 2, 3, 4, 5]
            ),
            0,
            "stock peers must never receive NamedPeers"
        );

        // Stage 1: peers 2 to 5 restart on Multi and register set 1, which keeps the legacy suite
        // for every peer. They reconnect to every peer under it.
        let ((since, _), opened) = (log(), received(&context, &peers, "greeting"));
        let keyed = world.keyed.lock().len();
        for index in 2..6 {
            restart(&context, &world, &mut peers, index, Level::Multi, 1);
        }
        track(&mut peers, 0..6, 1);
        settle(&context, &world, &peers, 1).await;
        check(&world, &peers, since, &[2, 3, 4, 5], |_, _| {
            Some(legacy_suite())
        });
        check_opened(&context, &peers, &opened, |local, peer| {
            local >= 2 || peer >= 2
        });
        one_connection(&world, &peers);

        // Stock and Multi peers verify each other's records, greeted or relayed, under the keys
        // their names are.
        {
            let keyed = &world.keyed.lock()[keyed..];
            let verifies = |local: usize, peer: usize| {
                keyed
                    .iter()
                    .any(|(l, p)| *l == names[local] && *p == names[peer])
            };
            assert!(
                (0..2).any(|local| (2..6).any(|peer| verifies(local, peer))),
                "a stock peer must verify a record of a Multi peer"
            );
            assert!(
                (2..6).any(|local| (0..2).any(|peer| verifies(local, peer))),
                "a Multi peer must verify a record of a stock peer"
            );
        }

        // Stock and Multi peers gossip under the same view of set 1, and nothing opens or closes.
        let (stock, multi) = ([0, 1], [2, 3, 4, 5]);
        let gossip = |peers: &[Peer]| {
            let bit_vecs = received(&context, peers, "bit_vec");
            total(&bit_vecs, &stock, &multi) + total(&bit_vecs, &multi, &stock)
        };
        let before = gossip(&peers);
        quiet(&context, &world).await;
        assert!(
            gossip(&peers) >= before + 8 * 4,
            "stock and Multi peers must gossip with each other"
        );
        assert_eq!(
            total(
                &received(&context, &peers, "named_peers"),
                &stock,
                &[0, 1, 2, 3, 4, 5]
            ),
            0,
            "stock peers must never receive NamedPeers while gossiping with Multi peers"
        );

        // Stage 2: peer 0 restarts on Multi and registers set 1 as it did on the stock upgrader.
        // It reaches its bootstrapper, peer 1, still on the stock upgrader.
        let ((since, _), opened) = (log(), received(&context, &peers, "greeting"));
        restart(&context, &world, &mut peers, 0, Level::Multi, 2);
        register(&mut peers, 0, 1);
        settle(&context, &world, &peers, 2).await;
        check(&world, &peers, since, &[0], |local, peer| {
            (local == 0 || peer == 0).then(legacy_suite)
        });
        check_opened(&context, &peers, &opened, |local, peer| {
            local == 0 || peer == 0
        });
        one_connection(&world, &peers);

        assert_eq!(
            total(
                &received(&context, &peers, "named_peers"),
                &[1],
                &[0, 1, 2, 3, 4, 5]
            ),
            0,
            "remaining stock peer must never receive NamedPeers"
        );

        // Peer 1 restarts on Multi the same way, bootstrapping from peer 0 at its new address.
        let ((since, _), opened) = (log(), received(&context, &peers, "greeting"));
        restart(&context, &world, &mut peers, 1, Level::Multi, 2);
        register(&mut peers, 1, 1);
        settle(&context, &world, &peers, 3).await;
        check(&world, &peers, since, &[1], |local, peer| {
            (local == 1 || peer == 1).then(legacy_suite)
        });
        check_opened(&context, &peers, &opened, |local, peer| {
            local == 1 || peer == 1
        });
        one_connection(&world, &peers);

        // Every peer registers set 2, under the current suite for every peer. Each legacy
        // connection is replaced under the current suite.
        let (start_of_stage, opened) = (log(), received(&context, &peers, "greeting"));
        let every = |_: usize, _: usize| true;
        track(&mut peers, 0..6, 2);
        replace(
            &context,
            &world,
            &names[..6],
            start_of_stage,
            &legacy_suite(),
            |_| current_suite(),
            every,
        )
        .await;
        settle(&context, &world, &peers, 4).await;
        check_reopened(&context, &peers, &opened, every);
        one_connection(&world, &peers);

        // Stage 3: every peer registers set 3, naming the ML-DSA-65 keys, and then set 4, which
        // keeps the current suite as the one to dial under. A node dials a peer under the suite
        // of the latest set naming it, so set 3 registered alone would move every connection to
        // the post-quantum suite and set 4 would move it back. Both are registered with no await
        // between them, so every tracker holds set 4 before any peer dials again. Each peer
        // verifies a record of every other under its post-quantum suite, and nothing opens or
        // closes.
        let (before, verified) = (log(), world.verified.lock().len());
        track(&mut peers, 0..6, 3);
        track(&mut peers, 0..6, 4);
        wait_for(
            &context,
            "each peer must verify a record of every other under its post-quantum suite",
            || {
                let verified = &world.verified.lock()[verified..];
                (0..6).all(|local| {
                    (0..6).all(|peer| {
                        local == peer || logged(verified, &names, local, peer, &post_quantum(peer))
                    })
                })
            },
        )
        .await;
        assert_eq!(log(), before, "no connection may open or close");
        assert!(
            total(
                &received(&context, &peers, "named_peers"),
                &[0, 1, 2, 3, 4, 5],
                &[0, 1, 2, 3, 4, 5]
            ) > 0,
            "post-quantum peer sets must exchange NamedPeers messages"
        );
        settle(&context, &world, &peers, 5).await;
        quiet(&context, &world).await;
        assert_eq!(log(), before, "no connection may open or close");

        // Stage 4a: peers 0 to 2 register sets 5 and 6, under the post-quantum suite for every
        // peer, and move to it among themselves. Peers 3 to 5 still dial under the current suite
        // and refuse the post-quantum dials of peers 0 to 2, so those connections stay open.
        let ahead = |index: usize| index < 3;
        let both_ahead = |local: usize, peer: usize| ahead(local) && ahead(peer);
        let (start_of_stage, opened) = (log(), received(&context, &peers, "greeting"));
        let failures = world.failed.lock().len();
        track(&mut peers, 0..3, 5);
        track(&mut peers, 0..3, 6);
        replace(
            &context,
            &world,
            &names[..6],
            start_of_stage,
            &current_suite(),
            post_quantum,
            both_ahead,
        )
        .await;
        wait_for(
            &context,
            "peers 3 to 5 must refuse a post-quantum dial of each of peers 0 to 2",
            || {
                let failed = &world.failed.lock()[failures..];
                (0..3).all(|local| {
                    (3..6).all(|peer| logged(failed, &names, local, peer, &post_quantum(peer)))
                })
            },
        )
        .await;
        settle(&context, &world, &peers, 6).await;
        assert!(
            closed_since(&world, &names[..6], start_of_stage.1)
                .iter()
                .all(|&(local, peer, _)| both_ahead(local, peer)),
            "no connection outside peers 0 to 2 may close"
        );
        check_reopened(&context, &peers, &opened, both_ahead);
        one_connection(&world, &peers);

        // Stage 4b: peers 3 to 5 register sets 5 and 6. Every remaining current connection is
        // replaced under the post-quantum suite.
        let (start_of_stage, opened) = (log(), received(&context, &peers, "greeting"));
        let behind = |local: usize, peer: usize| !both_ahead(local, peer);
        track(&mut peers, 3..6, 5);
        track(&mut peers, 3..6, 6);
        replace(
            &context,
            &world,
            &names[..6],
            start_of_stage,
            &current_suite(),
            post_quantum,
            behind,
        )
        .await;
        settle(&context, &world, &peers, 7).await;
        check_reopened(&context, &peers, &opened, behind);
        one_connection(&world, &peers);

        // Stage 5: the joiner starts on Multi with its ML-DSA-65 configuration alone and
        // bootstraps from peer 0 under peer 0's post-quantum suite. Every peer registers set 7,
        // which names the joiner. The joiner reaches every peer, and no other connection opens.
        let ((since, _), opened) = (log(), received(&context, &peers, "greeting"));
        start(&context, &world, &mut peers, 6, 7);
        let joiner = |local: usize, peer: usize| local == 6 || peer == 6;
        track(&mut peers, 0..7, 7);
        settle(&context, &world, &peers, 8).await;
        check(&world, &peers, since, &[6], |local, peer| {
            joiner(local, peer).then(|| post_quantum(peer))
        });
        check_opened(&context, &peers, &opened, joiner);
        one_connection(&world, &peers);
        assert!(
            total(
                &received(&context, &peers, "named_peers"),
                &[6],
                &[0, 1, 2, 3, 4, 5]
            ) > 0,
            "joiner must receive NamedPeers messages for set 7"
        );

        // Stage 6: every peer registers sets 8 and 9, as set 7. Nothing opens or closes.
        let before = log();
        track(&mut peers, 0..7, 8);
        track(&mut peers, 0..7, 9);
        settle(&context, &world, &peers, 9).await;
        quiet(&context, &world).await;
        assert_eq!(log(), before, "no connection may open or close");

        // Spot check the history of a few pairs by their first and last handshakes.
        let used = world.used.lock();
        let handshakes = |a: usize, b: usize| {
            used.iter()
                .filter(|(local, peer, _)| *local == names[a] && *peer == names[b])
                .map(|(_, _, suite)| suite.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(handshakes(2, 0).first(), Some(&legacy_suite()));
        assert_eq!(handshakes(2, 3).first(), Some(&legacy_suite()));
        assert_eq!(handshakes(0, 1).first(), Some(&legacy_suite()));
        assert_eq!(handshakes(0, 1).last(), Some(&post_quantum(1)));
        assert_eq!(handshakes(4, 0).last(), Some(&post_quantum(0)));
        assert_eq!(handshakes(6, 3).last(), Some(&post_quantum(3)));
        assert_eq!(handshakes(5, 6).last(), Some(&post_quantum(6)));
    });
}
