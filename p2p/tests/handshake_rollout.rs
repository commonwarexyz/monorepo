//! Checks that peers on different handshakes share one `lookup` network when every peer set names
//! the handshake to use with each peer.
//!
//! A peer set already carries an address per peer. Here it also carries a [Suite] per peer, so a
//! connection never negotiates anything:
//!
//! ```text
//!   name (32 bytes)            address          suite
//!   ------------------------   --------------   -----------------------------------------------
//!   A  its Ed25519 key         127.0.0.1:9000   Legacy       named by its key, SAKE V0, CUPS V0
//!   B  its Ed25519 key         127.0.0.1:9001   Current      named by its key, SAKE V1, CUPS V1
//!   C  its Ed25519 key         127.0.0.1:9002   PostQuantum  label for its ML-DSA-65 key, CUPS V1
//!   D  hash of its ML-DSA key  127.0.0.1:9003   PostQuantum  label for its ML-DSA-65 key, CUPS V1
//! ```
//!
//! A [Name] is 32 bytes that say nothing about how a peer authenticates. A suite says whether the
//! name is the key the peer must hold or a label for a key the suite carries, and a peer is always
//! verified under that key. A peer that began on Ed25519 is named by that key, so nothing it sends
//! changes, and it keeps the name when it registers an ML-DSA key. A peer that never had an Ed25519
//! key is named by the hash of its ML-DSA key. Under a post-quantum suite the name is a label, so
//! the handshake runs SAKE V2 and commits both names.
//!
//! The dialer uses the suite its latest peer set registers for the peer it dials. The listener
//! reads the dialer's name from the first frame and accepts any suite a peer set it still tracks
//! registers for that name. It finds the one the dialer used from the Syn:
//!
//! ```text
//!   dialer                                   listener
//!     | suite = latest set[listener]            |
//!     |-- name ------------------------------->| suites = tracked sets[name]
//!     |-- Syn -------------------------------->| suite = first the Syn verifies under
//!     |<------------------------------ SynAck --|
//!     |-- Ack -------------------------------->|
//! ```
//!
//! Two peers that register a new suite at different times therefore stay connected. The one that
//! is behind still dials under a suite the other accepts.
//!
//! Each peer registers a peer set once. In the staged rollout a peer on the stock upgrader
//! registers addresses alone, and a peer on [Rollout] registers an address and a [Suite] for each
//! peer.

use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::{
    ChaCha20Poly1305, Hasher, Sha256, Signer, ed25519,
    ml_dsa::{self, MlDsa65},
    ml_kem::MlKem768,
};
use commonware_p2p::{
    Address, AddressableManager as _, Receiver as _, Recipients, Sender as _,
    authenticated::lookup::{self, Config, Network, Oracle},
};
use commonware_runtime::{
    Clock, Handle, IoBufs, Quota, Runner as _, Sink, Spawner as _, Stream, Supervisor as _,
    deterministic,
};
use commonware_stream::{
    SakeCups, SakeCupsSuite, Sender as StreamSender, Upgrader,
    cups::{self, Cups},
    sake::{self, Multi, Sake, multi},
};
use commonware_utils::{
    Array, NZU32, NZUsize, ordered::Map, sequence::FixedBytes, sync::Mutex, vec::NonEmptyVec,
};
use rand_core::CryptoRng;
use std::{
    collections::HashSet,
    fmt::Debug,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};

const NAMESPACE: &[u8] = b"handshake_rollout";
const MAX_MESSAGE_SIZE: u32 = 1_024;
const SYNCHRONY_BOUND: Duration = Duration::from_secs(5);
const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(10);

/// Name of a peer on the network. The bytes say nothing about how the peer authenticates.
type Name = FixedBytes<32>;

/// Returns the name made of the 32 bytes of `bytes`, such as an Ed25519 key.
fn to_name<B: AsRef<[u8]>>(bytes: &B) -> Name {
    Name::new(bytes.as_ref().try_into().expect("name must be 32 bytes"))
}

/// Returns the name of a peer that has only an ML-DSA key.
fn ml_dsa_name(key: &ml_dsa::PublicKey<MlDsa65>) -> Name {
    to_name(&Sha256::hash(&[b"ML_DSA_65_NAME", key.as_ref()]))
}

/// Handshake a peer set assigns to one peer.
type Suite = cups::Suite<multi::Suite>;

/// Returns the suite of a peer named by its Ed25519 key, with X25519, SAKE V0, and CUPS V0.
fn legacy_suite() -> Suite {
    cups::Suite {
        handshake: multi::Suite::keyed::<ed25519::PublicKey, _>(
            &sake::X25519,
            Some(sake::Version::V0),
        ),
        version: Some(cups::Version::V0),
    }
}

/// Returns the suite of a peer named by its Ed25519 key, with X25519, SAKE V1, and CUPS V1.
fn current_suite() -> Suite {
    cups::Suite {
        handshake: multi::Suite::keyed::<ed25519::PublicKey, _>(
            &sake::X25519,
            Some(sake::Version::V1),
        ),
        version: Some(cups::Version::V1),
    }
}

/// Returns the suite of a peer whose name is a label for the ML-DSA-65 `key`, with ML-KEM-768
/// and CUPS V1. A labeled suite runs SAKE V2.
fn post_quantum_suite(key: ml_dsa::PublicKey<MlDsa65>) -> Suite {
    cups::Suite {
        handshake: multi::Suite::labeled(key, &MlKem768, 0),
        version: Some(cups::Version::V1),
    }
}

/// Handshakes of upgrader `U` as (local name, peer name, suite).
type Used<U = Rollout> = Arc<
    Mutex<
        Vec<(
            <U as Upgrader>::Name,
            <U as Upgrader>::Name,
            <U as Upgrader>::Suite,
        )>,
    >,
>;

/// Connections of upgrader `U` that closed, as (local name, peer name, suite, number of
/// handshakes completed before the close).
type Closed<U = Rollout> = Arc<
    Mutex<
        Vec<(
            <U as Upgrader>::Name,
            <U as Upgrader>::Name,
            <U as Upgrader>::Suite,
            usize,
        )>,
    >,
>;

/// Sending half of a connection of upgrader `U` that records when it is dropped.
struct Watched<U: Upgrader, T>
where
    U::Name: Clone,
    U::Suite: Clone,
{
    inner: T,
    connection: (U::Name, U::Name, U::Suite),
    used: Used<U>,
    closed: Closed<U>,
}

impl<U: Upgrader, T> Drop for Watched<U, T>
where
    U::Name: Clone,
    U::Suite: Clone,
{
    fn drop(&mut self) {
        let (local, peer, suite) = self.connection.clone();
        let completed = self.used.lock().len();
        self.closed.lock().push((local, peer, suite, completed));
    }
}

impl<U: Upgrader, T: StreamSender> StreamSender for Watched<U, T>
where
    U::Name: Clone + Send + Sync + 'static,
    U::Suite: Clone + Send + Sync + 'static,
{
    type Error = T::Error;

    fn send(
        &mut self,
        message: impl Into<IoBufs> + Send,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.send(message)
    }

    fn send_many<I>(&mut self, messages: I) -> impl Future<Output = Result<(), Self::Error>> + Send
    where
        I: IntoIterator + Send,
        I::Item: Into<IoBufs> + Send,
        I::IntoIter: Send,
    {
        self.inner.send_many(messages)
    }
}

/// Upgrader that records each dial it starts, the suite of each connection `inner` completes,
/// and when each connection closes.
#[derive(Clone)]
struct Recorded<U: Upgrader> {
    inner: U,
    dialed: Used<U>,
    used: Used<U>,
    closed: Closed<U>,
}

impl<U: Upgrader> Recorded<U>
where
    U::Name: Clone,
    U::Suite: Clone,
{
    /// Records the completed handshake of a connection and watches its sending half.
    fn watch<T>(&self, connection: (U::Name, U::Name, U::Suite), inner: T) -> Watched<U, T> {
        self.used.lock().push(connection.clone());
        Watched {
            inner,
            connection,
            used: self.used.clone(),
            closed: self.closed.clone(),
        }
    }
}

impl<U: Upgrader> Upgrader for Recorded<U>
where
    U::Name: Clone + Send + Sync + 'static,
    U::Suite: Clone + Send + Sync + 'static,
{
    const MAX_SIZE: u32 = U::MAX_SIZE;

    type Name = U::Name;
    type Suite = U::Suite;
    type Error = U::Error;
    type Sender<I: Stream, O: Sink> = Watched<U, U::Sender<I, O>>;
    type Receiver<I: Stream, O: Sink> = U::Receiver<I, O>;

    fn name(&self) -> U::Name {
        self.inner.name()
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
        let local = self.inner.name();
        self.dialed
            .lock()
            .push((local.clone(), peer.clone(), suite.clone()));
        let (sender, receiver) = self
            .inner
            .clone()
            .dial(
                context,
                namespace,
                max_message_size,
                peer.clone(),
                suite.clone(),
                stream,
                sink,
            )
            .await?;
        Ok((self.watch((local, peer, suite), sender), receiver))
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
        let local = self.inner.name();
        let (peer, suite, sender, receiver) = self
            .inner
            .clone()
            .listen(context, namespace, max_message_size, bouncer, stream, sink)
            .await?;
        let sender = self.watch((local, peer.clone(), suite.clone()), sender);
        Ok((peer, suite, sender, receiver))
    }
}

/// Upgrader that dials each peer under the [Suite] registered for it and accepts a peer under any
/// of the suites registered for it.
type Rollout = Cups<Multi<Name>, ChaCha20Poly1305>;

/// Returns the upgrader of the peer named `name`, with one configuration for each key it holds.
/// `ed25519` is `None` for a peer that never had an Ed25519 key.
fn rollout(
    name: Name,
    ed25519: Option<ed25519::PrivateKey>,
    key: ml_dsa::PrivateKey<MlDsa65>,
) -> Rollout {
    let mut handshake = Multi::new(name, SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE);
    if let Some(signer) = ed25519 {
        handshake = handshake.with(signer, sake::X25519, sake::Version::V1);
    }
    handshake = handshake.with(key, MlKem768, sake::Version::V2(0));
    Cups::new(handshake, cups::Version::V1)
}

/// Stock upgrader over Ed25519.
type Stock = SakeCups<ed25519::PrivateKey, ChaCha20Poly1305>;

/// Returns the stock upgrader of a peer named by its Ed25519 key, configured at the given
/// versions.
fn stock(signer: ed25519::PrivateKey, sake: sake::Version, cups: cups::Version) -> Stock {
    Cups::new(
        Sake {
            name: signer.public_key(),
            signer,
            kem: sake::X25519,
            synchrony_bound: SYNCHRONY_BOUND,
            max_handshake_age: MAX_HANDSHAKE_AGE,
            version: sake,
        },
        cups,
    )
}

/// Newest suite a peer supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Legacy,
    Current,
    PostQuantum,
}

/// Handle that registers peer sets with one running peer.
enum Manager {
    /// Stock upgrader. It names peers by Ed25519 key and runs its configured versions.
    Stock(OracleOf<Stock>),
    Rollout(OracleOf<Rollout>),
}

/// Running network of one peer.
struct Node {
    manager: Manager,
    tasks: Vec<Handle<()>>,
}

/// Peer of the simulated network.
struct Peer {
    /// `None` for a peer that never had an Ed25519 key.
    ed25519: Option<ed25519::PrivateKey>,
    key: ml_dsa::PrivateKey<MlDsa65>,
    level: Level,
    port: u16,
    node: Option<Node>,
}

impl Peer {
    fn name(&self) -> Name {
        self.ed25519.as_ref().map_or_else(
            || ml_dsa_name(&self.key.public_key()),
            |ed25519| to_name(&ed25519.public_key()),
        )
    }

    const fn address(&self) -> Address {
        Address::Symmetric(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.port))
    }

    /// Returns the oldest suite this peer can run. Only an Ed25519 key reaches below
    /// [Level::PostQuantum].
    const fn floor(&self) -> Level {
        match self.ed25519 {
            Some(_) => Level::Legacy,
            None => Level::PostQuantum,
        }
    }

    /// Returns the suite this peer registers for `other`: the newest one both support, or `None`
    /// if they share none.
    fn suite(&self, other: &Self) -> Option<Suite> {
        let level = self.level.min(other.level);
        if level < self.floor().max(other.floor()) {
            return None;
        }
        Some(match level {
            Level::Legacy => legacy_suite(),
            Level::Current => current_suite(),
            Level::PostQuantum => post_quantum_suite(other.key.public_key()),
        })
    }
}

/// State shared by every peer of one test.
#[derive(Clone, Default)]
struct World {
    /// Stage that every peer currently broadcasts.
    stage: Arc<AtomicU8>,
    /// Deliveries as (stage, sender, recipient).
    delivered: Arc<Mutex<HashSet<(u8, Name, Name)>>>,
    /// Dials each [Rollout] peer started.
    dialed: Used,
    used: Used,
    closed: Closed,
    /// Number of peer sets each peer tracks, if not the default.
    tracked: Option<NonZeroUsize>,
}

/// Returns the port a peer listens on after peer set `set`.
///
/// The deterministic network never frees a bound port, so a restarted peer needs a new one.
fn port(set: u64, index: usize) -> u16 {
    9_000 + 100 * u16::try_from(set).unwrap() + u16::try_from(index).unwrap()
}

/// Handle that registers peer sets with a network on upgrader `U`.
type OracleOf<U> = Oracle<<U as Upgrader>::Name, <U as Upgrader>::Suite>;

/// Starts a `lookup` network on `upgrader` that broadcasts the current stage and records every
/// delivery.
fn launch<U>(
    context: deterministic::Context,
    world: &World,
    upgrader: U,
    port: u16,
) -> (OracleOf<U>, Vec<Handle<()>>)
where
    U: Upgrader,
    U::Name: Array,
    U::Suite: lookup::Suite,
{
    // Start the network.
    let name = to_name(&upgrader.name());
    let mut config = Config::local(
        upgrader,
        NAMESPACE,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        NZUsize!(16),
        MAX_MESSAGE_SIZE,
        NZUsize!(1_000),
    );
    config.peer_connection_cooldown = Duration::from_millis(250);
    config.allowed_handshake_rate_per_ip = Quota::per_second(NZU32!(128));
    config.allowed_handshake_rate_per_subnet = Quota::per_second(NZU32!(256));
    config.dial_frequency = Duration::from_millis(200);
    if let Some(tracked) = world.tracked {
        config.tracked_peer_sets = tracked;
    }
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
            delivered
                .lock()
                .insert((stage, to_name(&from), name.clone()));
        }
    });
    (oracle, vec![network, broadcaster, recorder])
}

/// Starts `peer` on the upgrader its level calls for.
fn start(context: &deterministic::Context, world: &World, peer: &mut Peer, set: u64, index: usize) {
    let context = context
        .child("peer")
        .with_attribute("index", index)
        .with_attribute("set", set);
    let node = if peer.level == Level::Legacy {
        let signer = peer
            .ed25519
            .clone()
            .expect("stock peer must have an Ed25519 key");
        let (oracle, tasks) = launch(
            context,
            world,
            stock(signer, sake::Version::V0, cups::Version::V0),
            peer.port,
        );
        Node {
            manager: Manager::Stock(oracle),
            tasks,
        }
    } else {
        let upgrader = Recorded {
            inner: rollout(peer.name(), peer.ed25519.clone(), peer.key.clone()),
            dialed: world.dialed.clone(),
            used: world.used.clone(),
            closed: world.closed.clone(),
        };
        let (oracle, tasks) = launch(context, world, upgrader, peer.port);
        Node {
            manager: Manager::Rollout(oracle),
            tasks,
        }
    };
    peer.node = Some(node);
}

/// Registers peer set `set` with the peer at `index`. It registers the peers it shares a suite
/// with: an address alone on the stock upgrader, an address and a suite on [Rollout].
fn register(peers: &mut [Peer], index: usize, set: u64) {
    let reachable: Vec<_> = peers
        .iter()
        .filter_map(|other| Some((other, peers[index].suite(other)?)))
        .map(|(other, suite)| {
            let ed25519 = other.ed25519.as_ref().map(|key| key.public_key());
            (other.name(), ed25519, other.address(), suite)
        })
        .collect();
    let node = peers[index].node.as_mut().expect("peer must be running");
    match &mut node.manager {
        Manager::Stock(oracle) => {
            let peers: Vec<_> = reachable
                .into_iter()
                .map(|(_, ed25519, address, _)| {
                    (
                        ed25519.expect("stock peers must have Ed25519 keys"),
                        address,
                    )
                })
                .collect();
            let _ = oracle.track(set, Map::try_from(peers).unwrap());
        }
        Manager::Rollout(oracle) => {
            let peers: Vec<_> = reachable
                .into_iter()
                .map(|(name, _, address, suite)| (name, (address, suite)))
                .collect();
            let _ = oracle.track_suites(set, Map::try_from(peers).unwrap());
        }
    }
}

/// Registers peer set `set` with every peer.
fn track(peers: &mut [Peer], set: u64) {
    for index in 0..peers.len() {
        register(peers, index, set);
    }
}

/// Restarts the given peers at new levels, then registers peer set `set` with every peer.
fn upgrade(
    context: &deterministic::Context,
    world: &World,
    peers: &mut [Peer],
    set: u64,
    changes: &[(usize, Level)],
) {
    for &(index, level) in changes {
        let peer = &mut peers[index];
        let node = peer.node.take().expect("peer must be running");
        for task in node.tasks {
            task.abort();
        }
        peer.level = level;
        peer.port = port(set, index);
        start(context, world, peer, set, index);
    }
    track(peers, set);
}

/// Starts broadcasting `stage` and waits until every peer has received it from every peer it
/// shares a suite with. Then checks that peers that share no suite exchanged nothing.
async fn settle(context: &deterministic::Context, world: &World, peers: &[Peer], stage: u8) {
    let mut expected = Vec::new();
    let mut unexpected = Vec::new();
    for from in peers {
        for to in peers {
            let pair = (from.name(), to.name());
            if pair.0 == pair.1 {
                continue;
            }
            if from.suite(to).is_some() {
                expected.push(pair);
            } else {
                unexpected.push(pair);
            }
        }
    }
    exchange(context, world, stage, &expected).await;
    let delivered = world.delivered.lock();
    assert!(
        !unexpected
            .into_iter()
            .any(|(from, to)| delivered.contains(&(stage, from, to))),
        "peers that share no suite must not deliver this stage"
    );
}

/// Starts broadcasting `stage` and waits until it has arrived over each (sender, recipient) pair
/// in `pairs`.
async fn exchange(
    context: &deterministic::Context,
    world: &World,
    stage: u8,
    pairs: &[(Name, Name)],
) {
    world.stage.store(stage, Ordering::Relaxed);
    loop {
        let complete = {
            let delivered = world.delivered.lock();
            pairs
                .iter()
                .all(|(from, to)| delivered.contains(&(stage, from.clone(), to.clone())))
        };
        if complete {
            return;
        }
        context.sleep(Duration::from_millis(100)).await;
    }
}

/// Returns every ordered pair of distinct `names`.
fn everyone(names: &[Name]) -> Vec<(Name, Name)> {
    let mut pairs = Vec::new();
    for from in names {
        for to in names {
            if from != to {
                pairs.push((from.clone(), to.clone()));
            }
        }
    }
    pairs
}

/// Checks every handshake completed from log position `since` against the suite the current
/// levels call for, and that each peer in `started` completed one with every peer it shares a
/// suite with.
fn check(world: &World, peers: &[Peer], since: usize, started: &[usize]) {
    let used = world.used.lock();
    for (a_index, a) in peers.iter().enumerate() {
        // The stock upgrader records nothing.
        if a.level == Level::Legacy {
            continue;
        }
        for (b_index, b) in peers.iter().enumerate() {
            if a_index == b_index {
                continue;
            }
            let (a_name, b_name) = (a.name(), b.name());
            let fresh: Vec<_> = used[since..]
                .iter()
                .filter(|(local, peer, _)| *local == a_name && *peer == b_name)
                .map(|(_, _, suite)| suite)
                .collect();
            let Some(expected) = a.suite(b) else {
                assert!(
                    fresh.is_empty(),
                    "peer {a_index} must not connect to peer {b_index}"
                );
                continue;
            };
            if started.contains(&a_index) || started.contains(&b_index) {
                assert!(
                    !fresh.is_empty(),
                    "peer {a_index} must connect to peer {b_index}"
                );
            }
            assert!(
                fresh.into_iter().all(|suite| *suite == expected),
                "peer {a_index} must use the expected suite with peer {b_index}"
            );
        }
    }
}

/// Checks a staged rollout on a running network. Every peer starts on the stock Ed25519 upgrader
/// at V0. Most move to V1, some then register ML-DSA keys, and a peer that never had an Ed25519
/// key joins. After each stage every pair that shares a suite exchanges messages on the newest
/// one both support.
#[test]
fn staged_rollout_keeps_peers_connected() {
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        // Start every peer on the stock upgrader at SAKE V0 and CUPS V0.
        let world = World::default();
        let mut peers: Vec<Peer> = (0..7)
            .map(|index| Peer {
                ed25519: Some(ed25519::PrivateKey::from_seed(index as u64)),
                key: ml_dsa::PrivateKey::<MlDsa65>::from_seed(index as u64),
                level: Level::Legacy,
                port: port(0, index),
                node: None,
            })
            .collect();
        for (index, peer) in peers.iter_mut().enumerate() {
            start(&context, &world, peer, 0, index);
        }
        track(&mut peers, 0);
        settle(&context, &world, &peers, 0).await;

        // Move peers 2 through 6 to V1. Peers 0 and 1 keep running the stock upgrader.
        let since = world.used.lock().len();
        let changes = [2, 3, 4, 5, 6].map(|index| (index, Level::Current));
        upgrade(&context, &world, &mut peers, 1, &changes);
        settle(&context, &world, &peers, 1).await;
        check(&world, &peers, since, &[2, 3, 4, 5, 6]);

        // Peers 4 through 6 register ML-DSA keys and keep their names.
        let since = world.used.lock().len();
        let changes = [4, 5, 6].map(|index| (index, Level::PostQuantum));
        upgrade(&context, &world, &mut peers, 2, &changes);
        settle(&context, &world, &peers, 2).await;
        check(&world, &peers, since, &[4, 5, 6]);

        // Peer 7 joins with an ML-DSA key and no Ed25519 key. Its name is the first that does
        // not even decode as an Ed25519 key. It reaches the peers that registered ML-DSA keys
        // and no others.
        let since = world.used.lock().len();
        let key = (7..)
            .map(ml_dsa::PrivateKey::<MlDsa65>::from_seed)
            .find(|key| {
                let name = ml_dsa_name(&key.public_key());
                ed25519::PublicKey::decode(name.encode()).is_err()
            })
            .unwrap();
        peers.push(Peer {
            ed25519: None,
            key,
            level: Level::PostQuantum,
            port: port(3, 7),
            node: None,
        });
        start(&context, &world, &mut peers[7], 3, 7);
        track(&mut peers, 3);
        settle(&context, &world, &peers, 3).await;
        check(&world, &peers, since, &[7]);

        // Peer 3 registers an ML-DSA key and now reaches peer 7.
        let since = world.used.lock().len();
        upgrade(&context, &world, &mut peers, 4, &[(3, Level::PostQuantum)]);
        settle(&context, &world, &peers, 4).await;
        check(&world, &peers, since, &[3]);

        // Spot check the final mix by the last handshake each pair completed.
        let used = world.used.lock();
        let last = |a: usize, b: usize| {
            let (a, b) = (peers[a].name(), peers[b].name());
            used.iter()
                .rev()
                .find(|(local, peer, _)| *local == a && *peer == b)
                .map(|(_, _, suite)| suite.clone())
        };
        let post_quantum = |index: usize| Some(post_quantum_suite(peers[index].key.public_key()));
        assert!(last(2, 0) == Some(legacy_suite()));
        assert!(last(2, 3) == Some(current_suite()));
        assert!(last(4, 1) == Some(legacy_suite()));
        assert!(last(4, 2) == Some(current_suite()));
        assert!(last(4, 5) == post_quantum(5));
        assert!(last(3, 4) == post_quantum(4));
        assert!(last(7, 4) == post_quantum(4));
        assert!(last(3, 7) == post_quantum(7));
        assert!(last(7, 2).is_none());
        assert!(last(2, 7).is_none());
    });
}

/// Checks that `count` connections under the `old` suite closed, each after a handshake under the
/// suite that replaces it recorded from position `since` of `used`. `new` returns that suite for a
/// connection to a peer. The first end of a connection to close had completed its own handshake
/// under it, and the second end had seen one completed by either end.
fn replaced<K: PartialEq, S: PartialEq + Debug>(
    used: &[(K, K, S)],
    since: usize,
    closed: &[(K, K, S, usize)],
    old: &S,
    new: impl Fn(&K) -> S,
    count: usize,
) {
    assert_eq!(closed.len(), count);
    for (index, (local, peer, suite, completed)) in closed.iter().enumerate() {
        assert_eq!(suite, old, "each dropped sender must be of the old suite");
        let replaced = |from: &K, to: &K| {
            used[since..*completed]
                .iter()
                .any(|(l, p, s)| l == from && p == to && *s == new(to))
        };
        let first = !closed[..index]
            .iter()
            .any(|(l, p, s, _)| l == peer && p == local && s == suite);
        if first {
            assert!(
                replaced(local, peer),
                "the first end to close must have completed its replacement handshake"
            );
        } else {
            assert!(
                replaced(peer, local) || replaced(local, peer),
                "the second end must close after a replacement handshake completed"
            );
        }
    }
}

/// Checks two running peers that register a new suite at different times. The peer that is ahead
/// dials again under the new suite and keeps the connection made under the old suite, which still
/// carries messages. Once both register the new suite they connect under it, and the old
/// connection closes only after one of them completed a handshake under it. Evicting the peer set
/// that registered the old suite then changes nothing.
#[test]
fn peers_change_suite_without_losing_each_other() {
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        // Start two peers that each track two peer sets.
        let world = World {
            tracked: Some(NZUsize!(2)),
            ..Default::default()
        };
        let mut peers: Vec<Peer> = (0..2)
            .map(|index| Peer {
                ed25519: Some(ed25519::PrivateKey::from_seed(index as u64)),
                key: ml_dsa::PrivateKey::<MlDsa65>::from_seed(index as u64),
                level: Level::Current,
                port: port(0, index),
                node: None,
            })
            .collect();
        for (index, peer) in peers.iter_mut().enumerate() {
            start(&context, &world, peer, 0, index);
        }
        let current =
            |from: usize, to: usize| (peers[from].name(), peers[to].name(), current_suite());
        let current = [current(0, 1), current(1, 0)];

        // Both register the Ed25519 suite and exchange messages under it.
        track(&mut peers, 0);
        settle(&context, &world, &peers, 0).await;

        // Peer 0 alone goes on to register ML-DSA keys, so it dials under a suite peer 1 does not
        // know. Peer 0 holds one replacement reservation at a time, so a second dial starts only
        // after the first ended.
        let since = world.dialed.lock().len();
        for peer in peers.iter_mut() {
            peer.level = Level::PostQuantum;
        }
        register(&mut peers, 0, 1);
        context.sleep(Duration::from_secs(5)).await;
        let attempt = (
            peers[0].name(),
            peers[1].name(),
            post_quantum_suite(peers[1].key.public_key()),
        );
        let attempts = world.dialed.lock()[since..]
            .iter()
            .filter(|entry| **entry == attempt)
            .count();
        assert!(
            attempts >= 2,
            "peer 0 must dial peer 1 again under the new suite after its first dial ends"
        );

        // No handshake has completed under the new suite. The connection made under the old
        // suite stays open and carries messages both ways.
        assert!(
            world
                .used
                .lock()
                .iter()
                .all(|entry| current.contains(entry)),
            "peers must complete handshakes under the old suite alone"
        );
        settle(&context, &world, &peers, 1).await;
        assert!(
            world.closed.lock().is_empty(),
            "the connection under the old suite must stay open"
        );

        // Peer 1 catches up. The peers connect under ML-DSA, and the old connection closes only
        // after one of them completed that handshake.
        let since = world.used.lock().len();
        register(&mut peers, 1, 1);
        let post_quantum = |from: usize, to: usize| {
            let entry = (
                peers[from].name(),
                peers[to].name(),
                post_quantum_suite(peers[to].key.public_key()),
            );
            world.used.lock()[since..].contains(&entry)
        };
        while !(post_quantum(0, 1) && post_quantum(1, 0) && world.closed.lock().len() == 2) {
            context.sleep(Duration::from_millis(100)).await;
        }
        let new_suite = |name: &Name| {
            let peer = peers.iter().find(|peer| peer.name() == *name).unwrap();
            post_quantum_suite(peer.key.public_key())
        };
        replaced(
            &world.used.lock(),
            since,
            &world.closed.lock(),
            &current_suite(),
            new_suite,
            2,
        );
        settle(&context, &world, &peers, 2).await;

        // The next peer set evicts the one that registered the old suite. No connection opens
        // or closes.
        let handshakes = world.used.lock().len();
        track(&mut peers, 2);
        settle(&context, &world, &peers, 3).await;
        context.sleep(Duration::from_secs(5)).await;
        assert_eq!(world.used.lock().len(), handshakes);
        assert_eq!(world.closed.lock().len(), 2);
        check(&world, &peers, since, &[]);
    });
}

/// Returns the suite that shared peer set `set` registers for `peer` on every node: set 1 the
/// legacy suite, set 2 the current one, set 3 the post-quantum one.
fn shared_suite(set: u64, peer: &Peer) -> Suite {
    match set {
        1 => legacy_suite(),
        2 => current_suite(),
        3 => post_quantum_suite(peer.key.public_key()),
        _ => panic!("only sets 1 to 3 are shared"),
    }
}

/// Registers shared peer set `set` with the peer at `index`, under the suite [shared_suite]
/// gives each peer.
fn register_shared(peers: &mut [Peer], index: usize, set: u64) {
    let entries: Vec<_> = peers
        .iter()
        .map(|peer| (peer.name(), (peer.address(), shared_suite(set, peer))))
        .collect();
    let Some(Node {
        manager: Manager::Rollout(oracle),
        ..
    }) = &mut peers[index].node
    else {
        panic!("peer must run the rollout upgrader");
    };
    let _ = oracle.track_suites(set, Map::try_from(entries).unwrap());
}

/// Starts two peers that hold Ed25519 and ML-DSA keys, so they can run every shared suite.
fn start_pair(context: &deterministic::Context, world: &World) -> Vec<Peer> {
    let mut peers: Vec<Peer> = (0..2)
        .map(|index| Peer {
            ed25519: Some(ed25519::PrivateKey::from_seed(index as u64)),
            key: ml_dsa::PrivateKey::<MlDsa65>::from_seed(index as u64),
            level: Level::PostQuantum,
            port: port(0, index),
            node: None,
        })
        .collect();
    for (index, peer) in peers.iter_mut().enumerate() {
        start(context, world, peer, 0, index);
    }
    peers
}

/// Connection log of two peers on the shared peer sets, read by set.
struct Pair {
    world: World,
    names: [Name; 2],
    /// Each peer's name with the suite and set of every shared peer set.
    suites: Vec<(Name, Suite, u64)>,
}

impl Pair {
    fn new(world: &World, peers: &[Peer]) -> Self {
        let suites = peers
            .iter()
            .flat_map(|peer| (1..=3).map(|set| (peer.name(), shared_suite(set, peer), set)))
            .collect();
        Self {
            world: world.clone(),
            names: [peers[0].name(), peers[1].name()],
            suites,
        }
    }

    /// Returns the set whose suite for `peer` is `suite`.
    fn set(&self, peer: &Name, suite: &Suite) -> u64 {
        self.suites
            .iter()
            .find(|(name, s, _)| name == peer && s == suite)
            .map(|(_, _, set)| *set)
            .expect("every handshake must run a shared suite")
    }

    /// Returns the suite that `set` registers for `peer`.
    fn suite(&self, peer: &Name, set: u64) -> Suite {
        self.suites
            .iter()
            .find(|(name, _, s)| name == peer && *s == set)
            .map(|(_, suite, _)| suite.clone())
            .expect("every peer has a suite in every shared set")
    }

    /// Checks that every handshake either peer completed from log position `since` ran under
    /// `set`.
    fn check_handshakes(&self, since: usize, set: u64) {
        assert!(
            self.world.used.lock()[since..]
                .iter()
                .all(|(_, peer, suite)| self.set(peer, suite) == set),
            "every handshake must run under the suite of set {set}"
        );
    }

    /// Returns the number of dials the peer at `local` started under `set` from log position
    /// `since`.
    fn dials(&self, since: usize, local: usize, set: u64) -> usize {
        self.world.dialed.lock()[since..]
            .iter()
            .filter(|(l, peer, suite)| *l == self.names[local] && self.set(peer, suite) == set)
            .count()
    }

    /// Checks that every dial each peer started from log position `since` ran under the set
    /// `sets` gives for it.
    fn check_dials(&self, since: usize, sets: [u64; 2]) {
        for (local, set) in sets.into_iter().enumerate() {
            let dials = self.world.dialed.lock()[since..]
                .iter()
                .filter(|(l, _, _)| *l == self.names[local])
                .count();
            assert_eq!(
                self.dials(since, local, set),
                dials,
                "peer {local} must dial under the newest suite it tracks"
            );
        }
    }

    /// Returns the number of connections each peer holds to the other under `set`.
    fn open(&self, set: u64) -> [usize; 2] {
        let used = self.world.used.lock();
        let closed = self.world.closed.lock();
        [(0, 1), (1, 0)].map(|(local, peer)| {
            let (local, peer) = (&self.names[local], &self.names[peer]);
            let opened = used
                .iter()
                .filter(|(l, p, s)| l == local && p == peer && self.set(p, s) == set);
            let shut = closed
                .iter()
                .filter(|(l, p, s, _)| l == local && p == peer && self.set(p, s) == set);
            opened.count() - shut.count()
        })
    }

    /// Returns the connections under `set` that closed from log position `since`.
    fn closed(&self, since: usize, set: u64) -> Vec<(Name, Name, Suite, usize)> {
        self.world.closed.lock()[since..]
            .iter()
            .filter(|(_, peer, suite, _)| self.set(peer, suite) == set)
            .cloned()
            .collect()
    }

    /// Returns `true` once both peers hold a connection under `set` and the connection under
    /// `old` closed on both ends, from closed log position `since`.
    fn moved(&self, since: usize, old: u64, set: u64) -> bool {
        self.open(set).iter().all(|open| *open > 0) && self.closed(since, old).len() == 2
    }

    /// Checks that the connection under `old` closed on both ends from closed log position
    /// `closes`, each after a handshake under `set` recorded from log position `since`.
    fn check_replaced(&self, since: usize, closes: usize, old: u64, set: u64) {
        let old_suite = self.suite(&self.names[0], old);
        replaced(
            &self.world.used.lock(),
            since,
            &self.closed(closes, old),
            &old_suite,
            |peer| self.suite(peer, set),
            2,
        );
    }

    /// Checks that each peer holds one connection to the other.
    fn check_one_connection(&self) {
        let used = self.world.used.lock();
        let closed = self.world.closed.lock();
        for (local, peer) in [(0, 1), (1, 0)] {
            let (local, peer) = (&self.names[local], &self.names[peer]);
            let opened = used.iter().filter(|(l, p, _)| l == local && p == peer);
            let shut = closed.iter().filter(|(l, p, _, _)| l == local && p == peer);
            assert_eq!(
                opened.count() - shut.count(),
                1,
                "each peer must hold one connection to the other"
            );
        }
    }
}

/// Waits until `done` holds, checking every 100ms. Panics with `what` if it does not hold
/// within a minute.
async fn wait_for(context: &deterministic::Context, what: &str, mut done: impl FnMut() -> bool) {
    let deadline = context.current() + Duration::from_secs(60);
    while !done() {
        assert!(context.current() < deadline, "{what}");
        context.sleep(Duration::from_millis(100)).await;
    }
}

/// Checks two connected peers on shared peer sets, where set 1 registers the legacy suite for
/// both peers, set 2 the current one, and set 3 the post-quantum one. Each tracks three sets,
/// and peer 0 tracks each set one step before peer 1:
///
/// ```text
///   step   peer 0 tracks   peer 1 tracks   connections
///   1      1               1               under 1
///   2      1, 2            1               nothing under 2, nothing closes
///   3      1, 2, 3         1, 2            under 2, 1 closed at both ends, nothing under 3
///   4      1, 2, 3         1, 2, 3         under 3, 2 closed at both ends
/// ```
///
/// In each step no handshake completes under a suite other than the one the step expects, and
/// messages flow. In steps 2 and 3 each peer dials only under the newest suite it tracks, and
/// peer 0 dials at least twice under its newest suite. The connection under the previous suite
/// closes only after a handshake under the new one completed in the same step. A replacement may
/// also close, when both peers dial at once, and the peers then connect again. Each peer ends
/// with one connection to the other.
#[test]
fn peers_one_set_apart_follow_shared_suites() {
    deterministic::Runner::timed(Duration::from_secs(600)).start(|context| async move {
        let world = World {
            tracked: Some(NZUsize!(3)),
            ..Default::default()
        };
        let mut peers = start_pair(&context, &world);
        let pair = Pair::new(&world, &peers);
        let pairs = everyone(&pair.names);

        // Step 1: both track set 1. They connect under the legacy suite and exchange messages.
        register_shared(&mut peers, 0, 1);
        register_shared(&mut peers, 1, 1);
        exchange(&context, &world, 0, &pairs).await;
        assert_eq!(pair.open(1), [1, 1]);
        pair.check_handshakes(0, 1);

        // Step 2: peer 0 tracks set 2 and dials under the current suite, which peer 1 refuses.
        // After two such dials no handshake has completed under the current suite, no
        // connection has closed, each peer dialed only under its newest suite, and messages flow.
        let since = world.used.lock().len();
        let (dials, closes) = (world.dialed.lock().len(), world.closed.lock().len());
        register_shared(&mut peers, 0, 2);
        wait_for(&context, "peer 0 must dial under the current suite", || {
            pair.dials(dials, 0, 2) >= 2
        })
        .await;
        exchange(&context, &world, 1, &pairs).await;
        pair.check_handshakes(since, 1);
        assert_eq!(world.closed.lock().len(), closes, "no connection may close");
        pair.check_dials(dials, [2, 1]);

        // Step 3: peer 1 tracks set 2 and peer 0 tracks set 3. Both connect under the current
        // suite and close the legacy connection. After peer 0 dialed twice under the
        // post-quantum suite, every handshake of the step ran under the current suite, each peer
        // dialed only under its newest suite, and messages flow.
        let since = world.used.lock().len();
        let (dials, closes) = (world.dialed.lock().len(), world.closed.lock().len());
        register_shared(&mut peers, 1, 2);
        register_shared(&mut peers, 0, 3);
        wait_for(&context, "peers must move to the current suite", || {
            pair.moved(closes, 1, 2)
        })
        .await;
        pair.check_replaced(since, closes, 1, 2);
        wait_for(
            &context,
            "peer 0 must dial under the post-quantum suite",
            || pair.dials(dials, 0, 3) >= 2,
        )
        .await;
        exchange(&context, &world, 2, &pairs).await;
        pair.check_handshakes(since, 2);
        pair.check_dials(dials, [3, 2]);

        // Step 4: peer 1 tracks set 3. Both connect under the post-quantum suite alone, close
        // the current connection, and exchange messages.
        let (since, closes) = (world.used.lock().len(), world.closed.lock().len());
        register_shared(&mut peers, 1, 3);
        wait_for(
            &context,
            "peers must move to the post-quantum suite",
            || pair.moved(closes, 2, 3),
        )
        .await;
        pair.check_replaced(since, closes, 2, 3);
        exchange(&context, &world, 3, &pairs).await;
        pair.check_handshakes(since, 3);
        pair.check_one_connection();
    });
}

/// Checks two peers that start one set apart on the shared peer sets of
/// [peers_one_set_apart_follow_shared_suites]: peer 0 tracks sets 1 to 3 and peer 1 tracks sets
/// 1 and 2. They connect under the current suite, the newest both track, and exchange messages.
/// Until peer 1 tracks set 3, each peer dials only under the newest suite it tracks, peer 0
/// dials at least twice under the post-quantum suite, and no handshake completes under another
/// suite than the current one. Once peer 1 tracks set 3, no handshake completes under another
/// suite than the post-quantum one, both connect under it, and the current connection closes on
/// both ends after a post-quantum handshake. Each peer ends with one connection to the other.
#[test]
fn peers_one_set_apart_connect_under_the_suite_they_share() {
    deterministic::Runner::timed(Duration::from_secs(600)).start(|context| async move {
        let world = World {
            tracked: Some(NZUsize!(3)),
            ..Default::default()
        };
        let mut peers = start_pair(&context, &world);
        let pair = Pair::new(&world, &peers);
        let pairs = everyone(&pair.names);

        // Peer 0 tracks sets 1 to 3 and peer 1 tracks sets 1 and 2 before either connects. They
        // connect under the current suite alone and exchange messages, and peer 0 dials under
        // the post-quantum suite alone.
        for set in 1..=3 {
            register_shared(&mut peers, 0, set);
        }
        for set in 1..=2 {
            register_shared(&mut peers, 1, set);
        }
        wait_for(
            &context,
            "peers must connect under the current suite",
            || pair.open(2).iter().all(|open| *open > 0),
        )
        .await;
        wait_for(
            &context,
            "peer 0 must dial under the post-quantum suite",
            || pair.dials(0, 0, 3) >= 2,
        )
        .await;
        exchange(&context, &world, 0, &pairs).await;
        pair.check_handshakes(0, 2);
        pair.check_dials(0, [3, 2]);

        // Peer 1 tracks set 3. Both connect under the post-quantum suite alone, close the
        // current connection, and exchange messages.
        let (since, closes) = (world.used.lock().len(), world.closed.lock().len());
        register_shared(&mut peers, 1, 3);
        wait_for(
            &context,
            "peers must move to the post-quantum suite",
            || pair.moved(closes, 2, 3),
        )
        .await;
        pair.check_replaced(since, closes, 2, 3);
        exchange(&context, &world, 1, &pairs).await;
        pair.check_handshakes(since, 3);
        pair.check_one_connection();
    });
}

/// Checks that stock upgraders move part of a running network from V0 to V1. Peers 1 and 2
/// register the new versions for each other while peer 0 keeps registering addresses alone.
/// Peers 1 and 2 connect at V1, and the connection made at V0 closes only after one of them
/// completed a handshake at V1. No connection with peer 0 changes, and evicting the peer set that
/// registered V0 then changes nothing.
#[test]
fn stock_peers_move_to_new_versions() {
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        // Start three stock peers configured at V0 that each track two peer sets.
        let world = World {
            tracked: Some(NZUsize!(2)),
            ..Default::default()
        };
        let used = Used::<Stock>::default();
        let closed = Closed::<Stock>::default();
        let keys = [0, 1, 2].map(|seed| ed25519::PrivateKey::from_seed(seed).public_key());
        let names = keys.each_ref().map(to_name);
        let mut nodes = Vec::new();
        for index in 0..keys.len() {
            let upgrader = Recorded {
                inner: stock(
                    ed25519::PrivateKey::from_seed(index as u64),
                    sake::Version::V0,
                    cups::Version::V0,
                ),
                dialed: Used::<Stock>::default(),
                used: used.clone(),
                closed: closed.clone(),
            };
            let context = context.child("peer").with_attribute("index", index);
            nodes.push(launch(context, &world, upgrader, port(0, index)));
        }
        let address = |index: usize| {
            Address::Symmetric(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                port(0, index),
            ))
        };
        let addresses: Vec<_> = (0..keys.len())
            .map(|index| (keys[index].clone(), address(index)))
            .collect();

        // Every peer registers addresses alone. Each peer then holds the key it is named by and
        // runs the configured versions.
        for (oracle, _) in nodes.iter_mut() {
            let _ = oracle.track(0, Map::try_from(addresses.clone()).unwrap());
        }
        exchange(&context, &world, 0, &everyone(&names)).await;

        // Peers 1 and 2 register V1 for each other. They connect at V1, and the connection made
        // at V0 closes only after one of them completed a handshake at V1.
        let since = used.lock().len();
        let v1 = cups::Suite {
            handshake: sake::Suite::Keyed {
                version: Some(sake::Version::V1),
            },
            version: Some(cups::Version::V1),
        };
        let upgraded: Vec<_> = (0..keys.len())
            .map(|index| {
                let suite = if index == 0 {
                    SakeCupsSuite::keyed()
                } else {
                    v1.clone()
                };
                (keys[index].clone(), (address(index), suite))
            })
            .collect();
        let mut register = |set: u64| {
            for (index, (oracle, _)) in nodes.iter_mut().enumerate() {
                let _ = if index == 0 {
                    oracle.track(set, Map::try_from(addresses.clone()).unwrap())
                } else {
                    oracle.track_suites(set, Map::try_from(upgraded.clone()).unwrap())
                };
            }
        };
        register(1);
        let reconnected = |from: usize, to: usize| {
            let entry = (keys[from].clone(), keys[to].clone(), v1.clone());
            used.lock()[since..].contains(&entry)
        };
        while !(reconnected(1, 2) && reconnected(2, 1) && closed.lock().len() == 2) {
            context.sleep(Duration::from_millis(100)).await;
        }
        replaced(
            &used.lock(),
            since,
            &closed.lock(),
            &SakeCupsSuite::keyed(),
            |_| v1.clone(),
            2,
        );
        exchange(&context, &world, 1, &everyone(&names)).await;

        // The next peer set evicts the first. No connection opens or closes, so no connection
        // with peer 0 ever changed.
        let handshakes = used.lock().len();
        register(2);
        exchange(&context, &world, 2, &everyone(&names)).await;
        context.sleep(Duration::from_secs(5)).await;
        assert_eq!(used.lock().len(), handshakes);
        assert_eq!(closed.lock().len(), 2);
        assert!(
            used.lock()[since..]
                .iter()
                .all(|(local, peer, suite)| *suite == v1 && *local != keys[0] && *peer != keys[0])
        );
    });
}

/// Stock upgrader over Ed25519 between peers named by plain bytes.
type Labeled = SakeCups<ed25519::PrivateKey, ChaCha20Poly1305, sake::X25519, Name>;

/// A running [Labeled] peer: the key it holds, its port, and its network.
type LabeledNode = (
    ed25519::PublicKey,
    u16,
    (OracleOf<Labeled>, Vec<Handle<()>>),
);

/// Checks that stock peers named by bytes that are not their keys connect under the keys a peer
/// set registers, and that a peer changes its key and keeps its name. While the peer set that
/// registered the old key is tracked, the holder of the old key connects under the name whenever
/// the holder of the new key is not connected. Once that set is evicted it is refused:
///
/// ```text
///   tracked sets     new key holder       old key holder
///   --------------   ------------------   -----------------------
///   set 0            -                    connected
///   set 0, set 1     reached by peer 0    not checked
///   set 0, set 1     stopped              connected
///   set 1, set 2     stopped              refused
/// ```
#[test]
fn stock_peer_changes_key_and_keeps_name() {
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        // Name three peers by bytes unrelated to the keys they hold.
        let world = World {
            tracked: Some(NZUsize!(2)),
            ..Default::default()
        };
        let dialed = Used::<Labeled>::default();
        let used = Used::<Labeled>::default();
        let closed = Closed::<Labeled>::default();
        let names =
            [100, 101, 102].map(|seed| to_name(&ed25519::PrivateKey::from_seed(seed).public_key()));
        let start = |index: usize, seed: u64, port: u16| {
            let signer = ed25519::PrivateKey::from_seed(seed);
            let key = signer.public_key();
            let upgrader: Recorded<Labeled> = Recorded {
                inner: Cups::new(
                    Sake {
                        name: names[index].clone(),
                        signer,
                        kem: sake::X25519,
                        synchrony_bound: SYNCHRONY_BOUND,
                        max_handshake_age: MAX_HANDSHAKE_AGE,
                        version: sake::Version::V2(0),
                    },
                    cups::Version::V1,
                ),
                dialed: dialed.clone(),
                used: used.clone(),
                closed: closed.clone(),
            };
            let context = context
                .child("peer")
                .with_attribute("index", index)
                .with_attribute("port", port);
            (key, port, launch(context, &world, upgrader, port))
        };
        let mut nodes: Vec<_> = (0..names.len())
            .map(|index| start(index, index as u64, port(0, index)))
            .collect();

        // Registers with every peer the address and the key of every peer.
        let register = |nodes: &mut Vec<LabeledNode>, set: u64| {
            let peers: Vec<_> = nodes
                .iter()
                .enumerate()
                .map(|(index, (key, port, _))| {
                    let address =
                        Address::Symmetric(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port));
                    (
                        names[index].clone(),
                        (address, SakeCupsSuite::labeled(key.clone(), 0)),
                    )
                })
                .collect();
            for (_, _, (oracle, _)) in nodes.iter_mut() {
                let _ = oracle.track_suites(set, Map::try_from(peers.clone()).unwrap());
            }
        };

        // Every peer connects under the registered keys.
        register(&mut nodes, 0);
        exchange(&context, &world, 0, &everyone(&names)).await;
        let old = nodes[2].0.clone();
        assert!(used.lock().contains(&(
            names[0].clone(),
            names[2].clone(),
            SakeCupsSuite::labeled(old.clone(), 0)
        )));

        // A second node takes the name with a new key, and every peer registers it. The node that
        // holds the old key keeps running and hears of no later peer set.
        let since = used.lock().len();
        let _stale = nodes.remove(2);
        nodes.push(start(2, 50, port(1, 2)));
        let new = nodes[2].0.clone();
        register(&mut nodes, 1);
        exchange(&context, &world, 1, &everyone(&names)).await;

        // Peer 0 reaches the name under the new key.
        assert!(used.lock()[since..].contains(&(
            names[0].clone(),
            names[2].clone(),
            SakeCupsSuite::labeled(new, 0)
        )));

        // Stop the holder of the new key. Set 0 is still tracked, so the holder of the old key
        // connects under the name again and its messages arrive as the name's.
        let since = used.lock().len();
        for task in nodes[2].2.1.drain(..) {
            task.abort();
        }
        exchange(&context, &world, 2, &everyone(&names)).await;
        let accepted_old = |since: usize| {
            used.lock()[since..].iter().any(|(local, peer, suite)| {
                *local != names[2]
                    && *peer == names[2]
                    && suite.handshake
                        == (sake::Suite::Labeled {
                            key: old.clone(),
                            scheme: 0,
                        })
            })
        };
        assert!(
            accepted_old(since),
            "old key must be accepted while its peer set is tracked"
        );

        // Evict set 0. Once both others drop their senders under the old key, the eviction is in
        // place at each.
        let closes = closed.lock().len();
        register(&mut nodes, 2);
        let closed_old = |local: &Name| {
            closed.lock()[closes..].iter().any(|(l, peer, suite, _)| {
                l == local
                    && *peer == names[2]
                    && suite.handshake
                        == (sake::Suite::Labeled {
                            key: old.clone(),
                            scheme: 0,
                        })
            })
        };
        while !(closed_old(&names[0]) && closed_old(&names[1])) {
            context.sleep(Duration::from_millis(100)).await;
        }

        // Wait until the holder of the old key has dialed one of the others twice. It holds one
        // reservation per peer, so the second dial starts only after the first ended. By then no
        // other peer may have accepted the old key, and no stage 3 message may have arrived as the
        // name's.
        let since = used.lock().len();
        let dials = dialed.lock().len();
        world.stage.store(3, Ordering::Relaxed);
        let redialed = || {
            let dialed = dialed.lock();
            names[..2].iter().any(|other| {
                dialed[dials..]
                    .iter()
                    .filter(|(local, peer, _)| *local == names[2] && peer == other)
                    .count()
                    >= 2
            })
        };
        while !redialed() {
            context.sleep(Duration::from_millis(100)).await;
        }
        assert!(
            !accepted_old(since),
            "old key must be refused once its peer set is evicted"
        );
        assert!(
            !world
                .delivered
                .lock()
                .iter()
                .any(|(stage, from, _)| *stage == 3 && *from == names[2]),
            "holder of the old key must not be heard once its peer set is evicted"
        );
    });
}
