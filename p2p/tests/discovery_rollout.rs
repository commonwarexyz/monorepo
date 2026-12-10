//! Checks a staged move of a running `discovery` network from the stock Ed25519 handshake to
//! a multi-configuration [Sake], then to ML-DSA-65 keys, through the public API alone.
//!
//! Discovery registers no addresses. A node learns them from address records that other nodes
//! relay. A record signed by the key its name is verifies under the name alone. Any other carries
//! its suite's scheme byte and a length-prefixed signature over the peer name, address, timestamp,
//! and scheme byte; a receiver decodes it statelessly and verifies it against the suites it
//! currently tracks for that `(name, scheme)` pair (skipping untracked pairs).
//!
//! In [lookup](commonware_p2p::authenticated::lookup) no record is relayed, so two nodes may
//! register different keys for a third peer that holds both. Here versions change node by node
//! inside one peer set, and keys change at a peer set that every node registers alike. Each node
//! registers the set that names the next keys early, below the set that keeps the current ones. So
//! a node one set behind still accepts the next keys, and connected nodes learn each other's
//! records under them before the set that keeps the current ones is evicted.
//!
//! Six peers hold an Ed25519 key and an ML-DSA-65 key. A joiner holds only an ML-DSA-65 key. Every
//! peer bootstraps from peer 0, and peer 0 from peer 1:
//!
//! ```text
//!   stage  peer sets                    who                    connections
//!   0      0: by name                   all on stock           legacy
//!   1      1: legacy with 0 and 1,      2..5 restart on        legacy with 0 and 1, current
//!             current among 2..5        Multi                  among 2..5
//!   2      1 as before, then            0, then 1, restart     current
//!          2: current                   on Multi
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

mod common;

use common::{
    Closed, Recorded, Stock, Suite, Used, current_suite, legacy_suite, port, post_quantum_suite,
    replaced, rollout, stock, wait_for,
};
use commonware_codec::Read;
use commonware_cryptography::{ChaCha20Poly1305, Signer, ed25519};
use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa65};
use commonware_macros::test_traced;
use commonware_p2p::{
    Manager as _, Receiver as _, Recipients, Sender as _,
    authenticated::discovery::{self, Config, Network, Oracle},
};
use commonware_runtime::{
    Clock, Handle, Metrics as _, Quota, Runner as _, Sink, Spawner as _, Stream, Supervisor as _,
    deterministic,
};
use commonware_stream::{
    Upgrader,
    cups::{self, Cups},
    sake::{self, Sake},
};
use commonware_utils::{
    NZU32, NZUsize,
    ordered::{Map, Set},
    sync::Mutex,
    vec::NonEmptyVec,
};
use rand_core::CryptoRng;
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};

const NAMESPACE: &[u8] = b"discovery_rollout";
const MAX_MESSAGE_SIZE: u32 = 1_024;

/// Period at which a connection sends a bit vector.
const GOSSIP: Duration = Duration::from_secs(1);

/// Name of a peer. Discovery names peers by public keys of one type. The suite a peer set
/// registers for a name says whether the name is the key the peer holds or a label for another.
type Name = ed25519::PublicKey;

/// Upgrader of a peer that moved to multi-configuration [Sake].
type Rollout = Cups<Sake<Name>, ChaCha20Poly1305>;

/// Upgrader that records what [Recorded] records, each dial that failed, and each address record
/// it verified.
#[derive(Clone)]
struct Observed<U: Upgrader> {
    recorded: Recorded<U>,
    /// Dials that failed, as (local name, peer name, suite).
    failed: Used<U>,
    /// Address records verified, as (local name, name of the record, suite).
    verified: Used<U>,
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

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: U::Name,
        suite: U::Suite,
        stream: I,
        sink: O,
    ) -> Result<(Self::Sender<I, O>, Self::Receiver<I, O>), U::Error>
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
    ) -> Result<(U::Name, U::Suite, Self::Sender<I, O>, Self::Receiver<I, O>), U::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(U::Name) -> F + Send,
        F: Future<Output = Option<NonEmptyVec<U::Suite>>> + Send,
    {
        self.recorded
            .listen(context, namespace, max_message_size, bouncer, stream, sink)
            .await
    }
}

/// Signs and verifies address records as the recorded upgrader does.
impl<U: discovery::Upgrader> discovery::Records<U::Name, U::Suite> for Observed<U>
where
    U::Suite: Clone + Send + Sync + 'static,
{
    type Signature = U::Signature;

    fn signature_cfg(&self, suite: &U::Suite) -> Option<<U::Signature as Read>::Cfg> {
        self.recorded.inner.signature_cfg(suite)
    }

    fn max_signature_size(&self) -> usize {
        self.recorded.inner.max_signature_size()
    }

    fn sign(&self, suite: &U::Suite, namespace: &[u8], message: &[u8]) -> Option<U::Signature> {
        self.recorded.inner.sign(suite, namespace, message)
    }

    fn verify(
        &self,
        name: &U::Name,
        suite: &U::Suite,
        namespace: &[u8],
        message: &[u8],
        signature: &U::Signature,
    ) -> bool {
        let verified = self
            .recorded
            .inner
            .verify(name, suite, namespace, message, signature);
        if verified {
            let entry = (self.recorded.name(), name.clone(), suite.clone());
            self.verified.lock().push(entry);
        }
        verified
    }

    fn is_keyed(&self, name: &U::Name, suite: &U::Suite) -> bool {
        self.recorded.inner.is_keyed(name, suite)
    }

    fn local_is_keyed(&self, suite: &U::Suite) -> bool {
        self.recorded.inner.local_is_keyed(suite)
    }

    fn scheme(&self, suite: &U::Suite) -> Option<u8> {
        self.recorded.inner.scheme(suite)
    }

    fn keyed_signature_cfg(&self) -> Option<<U::Signature as Read>::Cfg> {
        self.recorded.inner.keyed_signature_cfg()
    }

    fn verify_keyed(
        &self,
        name: &U::Name,
        namespace: &[u8],
        message: &[u8],
        signature: &U::Signature,
    ) -> bool {
        self.recorded
            .inner
            .verify_keyed(name, namespace, message, signature)
    }
}

/// Handle that registers peer sets with a network on upgrader `U`.
type OracleOf<U> = Oracle<<U as Upgrader>::Name, <U as Upgrader>::Suite>;

/// Upgrader a peer runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    /// Stock upgrader at SAKE V0 and CUPS V0. It registers names alone.
    Stock,
    /// [Rollout]. It registers a [Suite] for each peer.
    Multi,
}

/// Handle that registers peer sets with one running peer.
enum Manager {
    Stock(OracleOf<Observed<Stock>>),
    Multi(OracleOf<Observed<Rollout>>),
}

/// Running network of one peer.
struct Node {
    manager: Manager,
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
    /// Dials each peer on [Rollout] started.
    dialed: Used<Rollout>,
    /// Dials each peer on [Rollout] started that failed.
    failed: Used<Rollout>,
    /// Address records each peer on [Rollout] verified.
    verified: Used<Rollout>,
    used: Used<Rollout>,
    closed: Closed<Rollout>,
    stock_dialed: Used<Stock>,
    /// Address records each stock peer verified.
    stock_verified: Used<Stock>,
    stock_used: Used<Stock>,
    stock_closed: Closed<Stock>,
}

impl World {
    /// Returns the number of handshakes completed and connections closed on either upgrader.
    fn activity(&self) -> [usize; 4] {
        [
            self.used.lock().len(),
            self.closed.lock().len(),
            self.stock_used.lock().len(),
            self.stock_closed.lock().len(),
        ]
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
) -> (OracleOf<U>, Vec<Handle<()>>)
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
    config.dial_frequency = Duration::from_millis(200);
    config.gossip_bit_vec_frequency = GOSSIP;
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
/// Peer 0 bootstraps from peer 1 and every other peer from peer 0, at its current address.
fn start(
    context: &deterministic::Context,
    world: &World,
    peers: &mut [Peer],
    index: usize,
    set: u64,
) {
    let bootstrapper_index = if index == 0 { 1 } else { 0 };
    let bootstrapper_name = peers[bootstrapper_index].name.clone();
    let bootstrapper_addr = peers[bootstrapper_index].address();
    let bootstrapper_pq = post_quantum_suite(peers[bootstrapper_index].key.public_key());
    let peer = &mut peers[index];
    peer.set = set;
    peer.port = port(set, index);
    let context = context
        .child("peer")
        .with_attribute("index", index)
        .with_attribute("set", set);
    let (manager, tasks) = match peer.level {
        Level::Stock => {
            let signer = peer
                .ed25519
                .clone()
                .expect("stock peer must have an Ed25519 key");
            let upgrader = Observed {
                recorded: Recorded {
                    inner: stock(signer, sake::Version::V0, cups::Version::V0),
                    dialed: world.stock_dialed.clone(),
                    used: world.stock_used.clone(),
                    closed: world.stock_closed.clone(),
                },
                // No check reads the failed dials of a stock peer.
                failed: Default::default(),
                verified: world.stock_verified.clone(),
            };
            let bootstrapper = (
                bootstrapper_name,
                bootstrapper_addr,
                Suite::keyed::<Name, _>(sake::X25519),
            );
            let (oracle, tasks) = launch(context, world, upgrader, peer.port, bootstrapper);
            (Manager::Stock(oracle), tasks)
        }
        Level::Multi => {
            let upgrader = Observed {
                recorded: Recorded {
                    inner: rollout(peer.name.clone(), peer.ed25519.clone(), peer.key.clone()),
                    dialed: world.dialed.clone(),
                    used: world.used.clone(),
                    closed: world.closed.clone(),
                },
                failed: world.failed.clone(),
                verified: world.verified.clone(),
            };
            let bootstrapper_suite = if set >= 7 {
                bootstrapper_pq
            } else {
                legacy_suite()
            };
            let bootstrapper = (bootstrapper_name, bootstrapper_addr, bootstrapper_suite);
            let (oracle, tasks) = launch(context, world, upgrader, peer.port, bootstrapper);
            (Manager::Multi(oracle), tasks)
        }
    };
    peer.node = Some(Node { manager, tasks });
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

/// Returns the suite the peer at `local` registers for the peer at `peer` in peer set `set`.
///
/// Set 1 gives a pair the current suite if both ran [Rollout] when it was first registered, and the
/// legacy suite otherwise. A stock node registers names alone there, which gives the same keys and
/// versions as the legacy suite. Every other set gives every peer the same suite on every node:
///
/// ```text
///   set           suite
///   1             legacy, or current between two of peers 2..5
///   2, 4          current
///   3, 5 and up   post-quantum
/// ```
fn suite(peers: &[Peer], set: u64, local: usize, peer: usize) -> Suite {
    match set {
        1 if (2..6).contains(&local) && (2..6).contains(&peer) => current_suite(),
        1 => legacy_suite(),
        2 | 4 => current_suite(),
        3 | 5.. => post_quantum_suite(peers[peer].key.public_key()),
        _ => panic!("set 0 registers names alone"),
    }
}

/// Registers peer set `set` with the peer at `index`: names alone on the stock upgrader, a name and
/// a suite on [Rollout].
fn register(peers: &mut [Peer], index: usize, set: u64) {
    let members = members(peers, set);
    let names: Vec<_> = members
        .iter()
        .map(|&peer| peers[peer].name.clone())
        .collect();
    let node = peers[index].node.as_ref().expect("peer must be running");
    let suites: Vec<_> = match node.manager {
        Manager::Stock(_) => Vec::new(),
        Manager::Multi(_) => members
            .iter()
            .map(|&peer| (peers[peer].name.clone(), suite(peers, set, index, peer)))
            .collect(),
    };
    let node = peers[index].node.as_mut().expect("peer must be running");
    match &mut node.manager {
        Manager::Stock(oracle) => {
            let _ = oracle.track(set, Set::try_from(names).unwrap());
        }
        Manager::Multi(oracle) => {
            let _ = oracle.track_suites(set, Map::try_from(suites).unwrap());
        }
    }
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

/// Checks every handshake a peer on [Rollout] completed from log position `since`. Each ran under the
/// suite `expect` gives its pair, and none completed for a pair it gives none. Each peer in
/// `started` completed one with every other running peer.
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
/// closed meanwhile, on either upgrader.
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

/// Checks the connections that came up since the greeting counts `before` were read. Each
/// connection carries one greeting each way, and a handshake that the listener refuses afterwards
/// carries none. So each pair of running peers that `opened` selects received exactly one more
/// greeting each way, and every other pair none.
fn check_opened(
    context: &deterministic::Context,
    peers: &[Peer],
    before: &Counts,
    opened: impl Fn(usize, usize) -> bool,
) {
    let after = received(context, peers, "greeting");
    for local in running(peers) {
        for peer in running(peers) {
            if local == peer {
                continue;
            }
            let key = (local, peers[local].set, peer);
            let count = after.get(&key).copied().unwrap_or_default()
                - before.get(&key).copied().unwrap_or_default();
            let expected = u64::from(opened(local, peer));
            assert_eq!(
                count, expected,
                "peer {local} must open {expected} connections with peer {peer}"
            );
        }
    }
}

/// Returns the connections of peers on [Rollout] that closed from log position `closes`, as
/// (local, peer, suite).
fn closed_since(world: &World, names: &[Name], closes: usize) -> Vec<(usize, usize, Suite)> {
    let position = |name: &Name| names.iter().position(|n| n == name).unwrap();
    world.closed.lock()[closes..]
        .iter()
        .map(|(local, peer, suite, _)| (position(local), position(peer), suite.clone()))
        .collect()
}

/// Checks that each running peer holds one connection to every other, counted from the
/// handshakes and closes of both upgraders.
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
                .count()
                + world
                    .stock_used
                    .lock()
                    .iter()
                    .filter(|(l, p, _)| pair(l, p))
                    .count();
            let shut = world
                .closed
                .lock()
                .iter()
                .filter(|(l, p, _, _)| pair(l, p))
                .count()
                + world
                    .stock_closed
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

/// Waits until the pairs that `moving` selects moved from the `old` suite to the one `new` gives
/// each peer, and checks the move from handshake log position `since` and closed log position
/// `closes`. Each connection under `old` closed at both ends, each after a handshake under the
/// new suite. A connection under the new suite may close too, when both ends dial at once, and the
/// pair then connects again. No other connection closed.
async fn replace(
    context: &deterministic::Context,
    world: &World,
    names: &[Name],
    (since, closes): (usize, usize),
    old: &Suite,
    new: impl Fn(usize) -> Suite,
    moving: impl Fn(usize, usize) -> bool,
) {
    let ends = (0..names.len())
        .flat_map(|a| (0..names.len()).map(move |b| (a, b)))
        .filter(|&(a, b)| a != b && moving(a, b))
        .count();
    let old_closes = || {
        world.closed.lock()[closes..]
            .iter()
            .filter(|(_, _, suite, _)| suite == old)
            .cloned()
            .collect::<Vec<_>>()
    };
    wait_for(context, "connections must move to the new suite", || {
        old_closes().len() == ends
    })
    .await;
    for (local, peer, suite) in closed_since(world, names, closes) {
        assert!(
            moving(local, peer),
            "peer {local} must keep its connection to peer {peer}"
        );
        assert!(
            suite == *old || suite == new(peer),
            "peer {local} must close no connection to peer {peer} under another suite"
        );
    }
    let position = |name: &Name| names.iter().position(|n| n == name).unwrap();
    replaced(
        &world.used.lock(),
        since,
        &old_closes(),
        old,
        |name| new(position(name)),
        ends,
    );
}

/// Runs the staged rollout of the module documentation on a running network and checks each
/// stage. Messages flow between every pair of running peers. Every handshake runs under the suite
/// the stage expects for its pair, and none completes for a pair the stage leaves alone. A pair
/// that should open a connection opens exactly one in the stage and every other pair none, as
/// greetings count them. A replaced connection closes only after a handshake under its replacement
/// completed. Each pair ends the stage with one connection. Quiet stages open and close nothing.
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

        // Stage 0: peers 0 to 5 start on the stock upgrader and register set 0 by name.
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

        // Stage 1: peers 2 to 5 restart on Multi and register set 1. They connect to peers 0 and 1
        // under the legacy suite and to each other under the current one.
        let ((since, _), opened) = (log(), received(&context, &peers, "greeting"));
        let verified = (
            world.verified.lock().len(),
            world.stock_verified.lock().len(),
        );
        for index in 2..6 {
            restart(&context, &world, &mut peers, index, Level::Multi, 1);
        }
        track(&mut peers, 0..6, 1);
        settle(&context, &world, &peers, 1).await;
        check(&world, &peers, since, &[2, 3, 4, 5], |local, peer| {
            Some(suite(&peers, 1, local, peer))
        });
        check_opened(&context, &peers, &opened, |local, peer| {
            local >= 2 || peer >= 2
        });
        one_connection(&world, &peers);

        // Stock and Multi peers verify each other's records, which carry the same keys under
        // different versions.
        {
            let stock_verified = &world.stock_verified.lock()[verified.1..];
            assert!(
                stock_verified
                    .iter()
                    .any(|(local, peer, _)| index(&peers, local) < 2 && index(&peers, peer) >= 2),
                "a stock peer must verify a record of a Multi peer"
            );
            let multi_verified = &world.verified.lock()[verified.0..];
            assert!(
                (2..6).any(|local| (0..2).any(|peer| logged(
                    multi_verified,
                    &names,
                    local,
                    peer,
                    &legacy_suite()
                ))),
                "a Multi peer must verify a record of a stock peer under the legacy suite"
            );
        }

        // Stock and Multi peers gossip under views of set 1 that differ in versions alone, and
        // nothing opens or closes.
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

        // Stage 2: peer 0 restarts on Multi and registers set 1 as it did on the stock upgrader,
        // under the legacy suite for every peer. It reaches its bootstrapper, peer 1, still on the
        // stock upgrader.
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
        let legacy = |local: usize, peer: usize| local < 2 || peer < 2;
        track(&mut peers, 0..6, 2);
        replace(
            &context,
            &world,
            &names[..6],
            start_of_stage,
            &legacy_suite(),
            |_| current_suite(),
            legacy,
        )
        .await;
        settle(&context, &world, &peers, 4).await;
        check(&world, &peers, start_of_stage.0, &[], |local, peer| {
            legacy(local, peer).then(current_suite)
        });
        check_opened(&context, &peers, &opened, legacy);
        one_connection(&world, &peers);

        // Stage 3: every peer registers set 3, naming the ML-DSA-65 keys, and then set 4, which
        // keeps the current suite as the one to dial under. Before any connection moves, each
        // peer verifies a record of every other under its post-quantum suite. Nothing opens or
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
        check(&world, &peers, start_of_stage.0, &[], |local, peer| {
            both_ahead(local, peer).then(|| post_quantum(peer))
        });
        check_opened(&context, &peers, &opened, both_ahead);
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
        check(&world, &peers, start_of_stage.0, &[], |local, peer| {
            behind(local, peer).then(|| post_quantum(peer))
        });
        check_opened(&context, &peers, &opened, behind);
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
        assert_eq!(handshakes(2, 3).first(), Some(&current_suite()));
        assert_eq!(handshakes(0, 1).first(), Some(&legacy_suite()));
        assert_eq!(handshakes(0, 1).last(), Some(&post_quantum(1)));
        assert_eq!(handshakes(4, 0).last(), Some(&post_quantum(0)));
        assert_eq!(handshakes(6, 3).last(), Some(&post_quantum(3)));
        assert_eq!(handshakes(5, 6).last(), Some(&post_quantum(6)));
    });
}
