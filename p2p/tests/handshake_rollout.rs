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
//! registers for that name. Under SAKE V2 the first frame also carries the scheme byte of the
//! dialer's suite, so the listener selects the one tracked suite with that byte and verifies the
//! Syn under it once. Only untagged legacy V0 and V1 suites are checked in order:
//!
//! ```text
//!   dialer                                   listener
//!     | suite = latest set[listener]            |
//!     |-- name, scheme byte under V2 --------->| V2: select the suite with that scheme byte
//!     |-- Syn -------------------------------->| V2: verify once (V0/V1: try legacy suites in order)
//!     |<------------------------------ SynAck --|
//!     |-- Ack -------------------------------->|
//! ```
//!
//! Two peers that register a new suite at different times therefore stay connected. The one that
//! is behind still dials under a suite the other accepts.
//!
//! Every node registers the same peers under the same suites at each peer set index. A new suite
//! reaches the network through a new index, which nodes may register at different times.

mod common;

use common::{
    Closed, MAX_HANDSHAKE_AGE, Recorded, SYNCHRONY_BOUND, Stock, Suite, Used, current_suite,
    legacy_suite, port, post_quantum_suite, replaced, rollout, stock, wait_for,
};
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::{ChaCha20Poly1305, Hasher, Sha256, Signer, ed25519};
use commonware_cryptography_ml_dsa::{self as ml_dsa, MlDsa65};
use commonware_macros::test_traced;
use commonware_p2p::{
    Address, Receiver as _, Recipients, Sender as _,
    authenticated::lookup::{self, Config, Network, Oracle},
};
use commonware_runtime::{
    Clock, Handle, Quota, Runner as _, Spawner as _, Supervisor as _, deterministic,
};
use commonware_stream::{
    SakeCups, SakeCupsSuite, Upgrader,
    cups::{self, Cups},
    sake::{self, Sake},
};
use commonware_utils::{Array, NZU32, NZUsize, ordered::Map, sequence::FixedBytes, sync::Mutex};
use std::{
    collections::HashSet,
    fmt::Debug,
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

/// Upgrader that dials each peer under the [Suite] registered for it and accepts a peer under any
/// of the suites registered for it.
type Rollout = SakeCups<Name, ChaCha20Poly1305>;

/// Suite a shared peer set registers for every peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    Legacy,
    Current,
    PostQuantum,
}

impl Level {
    /// Returns the suite of this level for `peer`.
    fn suite(self, peer: &Peer) -> Suite {
        match self {
            Self::Legacy => legacy_suite(),
            Self::Current => current_suite(),
            Self::PostQuantum => post_quantum_suite(peer.key.public_key()),
        }
    }
}

/// Handle that registers peer sets with one running peer.
enum Manager {
    /// Stock upgrader. It names peers by Ed25519 key.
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
    /// `true` while the peer runs the stock upgrader, which holds its Ed25519 key alone.
    stock: bool,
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
}

/// State shared by every peer of one test.
#[derive(Clone, Default)]
struct World {
    /// Stage that every peer currently broadcasts.
    stage: Arc<AtomicU8>,
    /// Deliveries as (stage, sender, recipient).
    delivered: Arc<Mutex<HashSet<(u8, Name, Name)>>>,
    /// Dials each [Rollout] peer started.
    dialed: Used<Rollout>,
    used: Used<Rollout>,
    closed: Closed<Rollout>,
    /// Number of peer sets each peer tracks, if not the default.
    tracked: Option<NonZeroUsize>,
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

/// Starts `peer` on the stock upgrader or on [Rollout].
fn start(context: &deterministic::Context, world: &World, peer: &mut Peer, set: u64, index: usize) {
    let context = context
        .child("peer")
        .with_attribute("index", index)
        .with_attribute("set", set);
    let node = if peer.stock {
        let signer = peer
            .ed25519
            .clone()
            .expect("stock peer must have an Ed25519 key");
        let (oracle, tasks) = launch(context, world, stock(signer), peer.port);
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

/// Registers with the peer at `index` shared peer set `set`, which names every peer under the
/// suite of `level`. A stock peer names each peer by its Ed25519 key.
fn register(peers: &mut [Peer], index: usize, set: u64, level: Level) {
    let members: Vec<_> = peers
        .iter()
        .map(|peer| {
            let ed25519 = peer.ed25519.as_ref().map(|key| key.public_key());
            (peer.name(), ed25519, peer.address(), level.suite(peer))
        })
        .collect();
    let node = peers[index].node.as_mut().expect("peer must be running");
    match &mut node.manager {
        Manager::Stock(oracle) => {
            let peers: Vec<_> = members
                .into_iter()
                .map(|(_, ed25519, address, suite)| {
                    let key = ed25519.expect("stock peers must have Ed25519 keys");
                    (key, (address, suite))
                })
                .collect();
            let _ = oracle.track_suites(set, Map::try_from(peers).unwrap());
        }
        Manager::Rollout(oracle) => {
            let peers: Vec<_> = members
                .into_iter()
                .map(|(name, _, address, suite)| (name, (address, suite)))
                .collect();
            let _ = oracle.track_suites(set, Map::try_from(peers).unwrap());
        }
    }
}

/// Registers with every peer shared peer set `set` under the suite of `level`.
fn track(peers: &mut [Peer], set: u64, level: Level) {
    for index in 0..peers.len() {
        register(peers, index, set, level);
    }
}

/// Restarts the peers at `indices` on [Rollout] at the ports of peer set `set`.
fn upgrade(
    context: &deterministic::Context,
    world: &World,
    peers: &mut [Peer],
    set: u64,
    indices: &[usize],
) {
    for &index in indices {
        let peer = &mut peers[index];
        let node = peer.node.take().expect("peer must be running");
        for task in node.tasks {
            task.abort();
        }
        peer.stock = false;
        peer.port = port(set, index);
        start(context, world, peer, set, index);
    }
}

/// Starts broadcasting `stage` and waits until every peer has received it from every other.
async fn settle(context: &deterministic::Context, world: &World, peers: &[Peer], stage: u8) {
    let names: Vec<_> = peers.iter().map(Peer::name).collect();
    exchange(context, world, stage, &everyone(&names)).await;
}

/// Waits until each [Rollout] peer among `members` completed a handshake under the suite of
/// `level` with every other peer among `members`, from handshake log position `since`.
async fn connected(
    context: &deterministic::Context,
    world: &World,
    peers: &[Peer],
    members: &[usize],
    since: usize,
    level: Level,
) {
    wait_for(
        context,
        "peers must connect under the suite of the level",
        || {
            let used = world.used.lock();
            members.iter().all(|&a| {
                peers[a].stock
                    || members.iter().filter(|&&b| a != b).all(|&b| {
                        let entry = (peers[a].name(), peers[b].name(), level.suite(&peers[b]));
                        used[since..].contains(&entry)
                    })
            })
        },
    )
    .await;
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

/// Waits until both `ends` moved from the `old` suite to the one `new` gives each peer, and checks
/// the move from handshake log position `since` and closed log position `closes`. Each end closed
/// its connection under `old` once and holds one connection under the new suite. The first close
/// came after that end's own handshake under the new suite. The second may be caused by either
/// end, and came after a handshake under the new suite at either end. A connection under the new
/// suite may close too, when both ends dial at once, and the pair then connects again. No other
/// connection closed.
async fn moved<U: Upgrader>(
    context: &deterministic::Context,
    (used, closed): (&Used<U>, &Closed<U>),
    (since, closes): (usize, usize),
    ends: &[U::Name; 2],
    old: &U::Suite,
    new: impl Fn(&U::Name) -> U::Suite,
) where
    U::Name: PartialEq + Clone,
    U::Suite: PartialEq + Debug + Clone,
{
    let pair = |local: &U::Name, peer: &U::Name| {
        (*local == ends[0] && *peer == ends[1]) || (*local == ends[1] && *peer == ends[0])
    };
    let open = |local: &U::Name, peer: &U::Name| {
        let suite = new(peer);
        let opened = used
            .lock()
            .iter()
            .filter(|(l, p, s)| l == local && p == peer && *s == suite)
            .count();
        let shut = closed
            .lock()
            .iter()
            .filter(|(l, p, s, _)| l == local && p == peer && *s == suite)
            .count();
        opened - shut
    };
    let old_closes = || {
        closed.lock()[closes..]
            .iter()
            .filter(|(local, peer, suite, _)| pair(local, peer) && suite == old)
            .cloned()
            .collect::<Vec<_>>()
    };
    wait_for(context, "both ends must move to the new suite", || {
        old_closes().len() == 2 && open(&ends[0], &ends[1]) == 1 && open(&ends[1], &ends[0]) == 1
    })
    .await;
    for (local, peer, suite, _) in &closed.lock()[closes..] {
        assert!(pair(local, peer), "no other connection may close");
        assert!(
            suite == old || *suite == new(peer),
            "no connection under another suite may close"
        );
    }
    replaced(&used.lock(), since, &old_closes(), old, &new, 2);
}

/// Checks that every handshake completed from log position `since` ran under the suite of one of
/// `levels`, and that each peer in `started` completed one with every other peer.
fn check(world: &World, peers: &[Peer], since: usize, levels: &[Level], started: &[usize]) {
    let used = world.used.lock();
    for (a_index, a) in peers.iter().enumerate() {
        // The stock upgrader records nothing.
        if a.stock {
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
            if started.contains(&a_index) || started.contains(&b_index) {
                assert!(
                    !fresh.is_empty(),
                    "peer {a_index} must connect to peer {b_index}"
                );
            }
            assert!(
                fresh
                    .into_iter()
                    .all(|suite| levels.iter().any(|level| *suite == level.suite(b))),
                "peer {a_index} must use the expected suite with peer {b_index}"
            );
        }
    }
}

/// Checks a staged rollout on a running network of shared peer sets. Every node registers the
/// same peers under the same suites at each index. Binaries are upgraded while the sets keep the
/// legacy suite, then new sets move every peer to the current suite and then to the post-quantum
/// one. Peers 0 to 3 register each new suite before the others, and every pair keeps exchanging
/// messages under the older set both still track:
///
/// ```text
///   set   suite          change
///   0     legacy         every peer on the stock upgrader
///   1     legacy         peers 2 to 6 restart on Rollout
///   2     legacy         peers 0 and 1 restart on Rollout
///   3     current        peers 0 to 3 register first, then peers 4 to 6
///   4     post-quantum   peer 7 joins, peers 0 to 3 and 7 register first, then peers 4 to 6
/// ```
#[test_traced]
fn staged_rollout_keeps_peers_connected() {
    deterministic::Runner::timed(Duration::from_secs(300)).start(|context| async move {
        // Start every peer on the stock upgrader under the legacy suite of set 0.
        let world = World::default();
        let mut peers: Vec<Peer> = (0..7)
            .map(|index| Peer {
                ed25519: Some(ed25519::PrivateKey::from_seed(index as u64)),
                key: ml_dsa::PrivateKey::<MlDsa65>::from_seed(index as u64),
                stock: true,
                port: port(0, index),
                node: None,
            })
            .collect();
        for (index, peer) in peers.iter_mut().enumerate() {
            start(&context, &world, peer, 0, index);
        }
        track(&mut peers, 0, Level::Legacy);
        settle(&context, &world, &peers, 0).await;

        // Restart peers 2 to 6 on Rollout. Set 1 keeps the legacy suite and gives their new
        // addresses, so stock and Rollout peers connect under it.
        let since = world.used.lock().len();
        upgrade(&context, &world, &mut peers, 1, &[2, 3, 4, 5, 6]);
        track(&mut peers, 1, Level::Legacy);
        settle(&context, &world, &peers, 1).await;
        check(&world, &peers, since, &[Level::Legacy], &[2, 3, 4, 5, 6]);

        // Restart peers 0 and 1 on Rollout under set 2, still legacy.
        let since = world.used.lock().len();
        upgrade(&context, &world, &mut peers, 2, &[0, 1]);
        track(&mut peers, 2, Level::Legacy);
        settle(&context, &world, &peers, 2).await;
        check(&world, &peers, since, &[Level::Legacy], &[0, 1]);

        // Peers 0 to 3 register set 3 and move to the current suite among themselves. Every
        // pair still exchanges messages, under the legacy suite of set 2 when only one end
        // registered set 3.
        let since = world.used.lock().len();
        for index in 0..4 {
            register(&mut peers, index, 3, Level::Current);
        }
        connected(
            &context,
            &world,
            &peers,
            &[0, 1, 2, 3],
            since,
            Level::Current,
        )
        .await;
        settle(&context, &world, &peers, 3).await;

        // Peers 4 to 6 register set 3, and every pair moves to the current suite.
        for index in 4..7 {
            register(&mut peers, index, 3, Level::Current);
        }
        let all: Vec<_> = (0..peers.len()).collect();
        connected(&context, &world, &peers, &all, since, Level::Current).await;
        settle(&context, &world, &peers, 4).await;
        check(&world, &peers, since, &[Level::Current], &[]);

        // Peer 7 joins with an ML-DSA key and no Ed25519 key. Its name is the first that does
        // not even decode as an Ed25519 key.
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
            stock: false,
            port: port(4, 7),
            node: None,
        });
        start(&context, &world, &mut peers[7], 4, 7);

        // Peers 0 to 3 and 7 register set 4. They move to the post-quantum suite among
        // themselves, while peers 4 to 6 keep the current suite of set 3 with peers 0 to 3 and
        // do not know peer 7 yet.
        let ahead = [0, 1, 2, 3, 7];
        for index in ahead {
            register(&mut peers, index, 4, Level::PostQuantum);
        }
        connected(&context, &world, &peers, &ahead, since, Level::PostQuantum).await;
        let names: Vec<_> = peers.iter().map(Peer::name).collect();
        let pairs: Vec<_> = everyone(&names)
            .into_iter()
            .filter(|(from, to)| *from != names[7] && *to != names[7])
            .chain(everyone(&ahead.map(|index| names[index].clone())))
            .collect();
        exchange(&context, &world, 5, &pairs).await;

        // Peers 4 to 6 register set 4, and every pair moves to the post-quantum suite.
        for index in 4..7 {
            register(&mut peers, index, 4, Level::PostQuantum);
        }
        let all: Vec<_> = (0..peers.len()).collect();
        connected(&context, &world, &peers, &all, since, Level::PostQuantum).await;
        settle(&context, &world, &peers, 6).await;
        check(
            &world,
            &peers,
            since,
            &[Level::Current, Level::PostQuantum],
            &[7],
        );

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
        assert!(last(0, 1) == post_quantum(1));
        assert!(last(2, 0) == post_quantum(0));
        assert!(last(4, 5) == post_quantum(5));
        assert!(last(6, 3) == post_quantum(3));
        assert!(last(7, 4) == post_quantum(4));
        assert!(last(5, 7) == post_quantum(7));
    });
}

/// Checks two running peers that register a new suite at different times. The peer that is ahead
/// dials again under the new suite and keeps the connection made under the old suite, which still
/// carries messages. Once both register the new suite they connect under it, and each closes the
/// old connection only after a handshake under it completed. Evicting the peer set that registered
/// the old suite then changes nothing.
#[test_traced]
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
                stock: false,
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

        // Both register the Ed25519 suite and exchange messages under it. A connection may close
        // meanwhile, when both peers dial at once.
        track(&mut peers, 0, Level::Current);
        settle(&context, &world, &peers, 0).await;
        let closes = world.closed.lock().len();

        // Peer 0 alone goes on to register set 1, which names the ML-DSA keys, so it dials under a
        // suite peer 1 does not know. Peer 0 holds one replacement reservation at a time, so a
        // second dial starts only after the first ended.
        let since = world.dialed.lock().len();
        register(&mut peers, 0, 1, Level::PostQuantum);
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
        assert_eq!(
            world.closed.lock().len(),
            closes,
            "the connection under the old suite must stay open"
        );

        // Peer 1 catches up. The peers connect under ML-DSA, and each closes the old connection
        // only after a handshake under ML-DSA completed.
        let log = (world.used.lock().len(), world.closed.lock().len());
        register(&mut peers, 1, 1, Level::PostQuantum);
        let new_suite = |name: &Name| {
            let peer = peers.iter().find(|peer| peer.name() == *name).unwrap();
            post_quantum_suite(peer.key.public_key())
        };
        let ends = [peers[0].name(), peers[1].name()];
        moved::<Rollout>(
            &context,
            (&world.used, &world.closed),
            log,
            &ends,
            &current_suite(),
            new_suite,
        )
        .await;
        settle(&context, &world, &peers, 2).await;

        // The next peer set evicts the one that registered the old suite. No connection opens
        // or closes.
        let settled = (world.used.lock().len(), world.closed.lock().len());
        track(&mut peers, 2, Level::PostQuantum);
        settle(&context, &world, &peers, 3).await;
        context.sleep(Duration::from_secs(5)).await;
        assert_eq!(
            (world.used.lock().len(), world.closed.lock().len()),
            settled
        );
        check(&world, &peers, log.0, &[Level::PostQuantum], &[]);
    });
}

/// Returns the suite that shared peer set `set` registers for `peer` on every node: set 1 the
/// legacy suite, set 2 the current one, set 3 the post-quantum one.
fn shared_suite(set: u64, peer: &Peer) -> Suite {
    let level = match set {
        1 => Level::Legacy,
        2 => Level::Current,
        3 => Level::PostQuantum,
        _ => panic!("only sets 1 to 3 are shared"),
    };
    level.suite(peer)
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
            stock: false,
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
#[test_traced]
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
#[test_traced]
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

/// Checks that stock upgraders move a running network from V0 to V1 through shared peer sets.
/// Set 0 registers V0 for every peer and sets 1 and 2 register V1:
///
/// ```text
///   step   peer 0 tracks   peers 1, 2 track   connections
///   1      0               0                  every pair at V0
///   2      0               0, 1               1 and 2 move to V1, peer 0 keeps V0
///   3      0, 1            0, 1               peer 0 moves to V1
///   4      1, 2            1, 2               nothing opens or closes
/// ```
///
/// Each connection made at V0 closes only after a handshake at V1 completed.
#[test_traced]
fn stock_peers_move_to_new_versions() {
    deterministic::Runner::timed(Duration::from_secs(120)).start(|context| async move {
        // Start three stock peers that each track two peer sets.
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
                inner: stock(ed25519::PrivateKey::from_seed(index as u64)),
                dialed: Used::<Stock>::default(),
                used: used.clone(),
                closed: closed.clone(),
            };
            let context = context.child("peer").with_attribute("index", index);
            nodes.push(launch(context, &world, upgrader, port(0, index)));
        }
        let (v0, v1) = (legacy_suite(), current_suite());
        let shared = |suite: &Suite| {
            let peers: Vec<_> = (0..keys.len())
                .map(|index| {
                    let address = Address::Symmetric(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        port(0, index),
                    ));
                    (keys[index].clone(), (address, suite.clone()))
                })
                .collect();
            Map::try_from(peers).unwrap()
        };

        // Every peer registers set 0 at V0 and exchanges messages.
        for (oracle, _) in nodes.iter_mut() {
            let _ = oracle.track_suites(0, shared(&v0));
        }
        exchange(&context, &world, 0, &everyone(&names)).await;

        // Peers 1 and 2 register set 1. They connect at V1, and each closes the connection made
        // at V0 only after a handshake at V1 completed. Peer 0 refuses their dials at V1, so its
        // connections stay at V0 and carry messages.
        let log = (used.lock().len(), closed.lock().len());
        for (oracle, _) in nodes[1..].iter_mut() {
            let _ = oracle.track_suites(1, shared(&v1));
        }
        moved::<Stock>(
            &context,
            (&used, &closed),
            log,
            &[keys[1].clone(), keys[2].clone()],
            &v0,
            |_| v1.clone(),
        )
        .await;
        exchange(&context, &world, 1, &everyone(&names)).await;
        let with_zero = |local: &ed25519::PublicKey, peer: &ed25519::PublicKey| {
            *local == keys[0] || *peer == keys[0]
        };
        assert!(
            used.lock()[log.0..]
                .iter()
                .all(|(local, peer, _)| !with_zero(local, peer)),
            "no handshake with peer 0 may complete before it registers set 1"
        );
        assert!(
            closed.lock()[log.1..]
                .iter()
                .all(|(local, peer, _, _)| !with_zero(local, peer)),
            "no connection with peer 0 may close before it registers set 1"
        );

        // Peer 0 registers set 1. Its connections move to V1, and each end closes its connection
        // made at V0 only after a handshake at V1 completed.
        let log = (used.lock().len(), closed.lock().len());
        let _ = nodes[0].0.track_suites(1, shared(&v1));
        let old_closes = || {
            closed.lock()[log.1..]
                .iter()
                .filter(|(_, _, suite, _)| *suite == v0)
                .cloned()
                .collect::<Vec<_>>()
        };
        let open = |local: usize, peer: usize| {
            let (local, peer) = (&keys[local], &keys[peer]);
            let opened = used
                .lock()
                .iter()
                .filter(|(l, p, s)| l == local && p == peer && *s == v1)
                .count();
            let shut = closed
                .lock()
                .iter()
                .filter(|(l, p, s, _)| l == local && p == peer && *s == v1)
                .count();
            opened - shut
        };
        wait_for(&context, "connections with peer 0 must move to V1", || {
            old_closes().len() == 4
                && [(0, 1), (1, 0), (0, 2), (2, 0)]
                    .into_iter()
                    .all(|(local, peer)| open(local, peer) == 1)
        })
        .await;
        replaced(&used.lock(), log.0, &old_closes(), &v0, |_| v1.clone(), 4);
        exchange(&context, &world, 2, &everyone(&names)).await;

        // Set 2 evicts set 0 at every peer. No connection opens or closes.
        let settled = (used.lock().len(), closed.lock().len());
        for (oracle, _) in nodes.iter_mut() {
            let _ = oracle.track_suites(2, shared(&v1));
        }
        exchange(&context, &world, 3, &everyone(&names)).await;
        context.sleep(Duration::from_secs(5)).await;
        assert_eq!((used.lock().len(), closed.lock().len()), settled);
        assert!(
            used.lock()[log.0..]
                .iter()
                .all(|(_, _, suite)| *suite == v1),
            "every handshake after peer 0 registers set 1 must run at V1"
        );
    });
}

/// Stock upgrader over Ed25519 between peers named by plain bytes.
type Labeled = SakeCups<Name, ChaCha20Poly1305>;

/// Returns the scheme byte shared peer set `set` gives every [Labeled] peer: 0 in set 0 and 1 in
/// later sets.
const fn labeled_scheme(set: u64) -> u8 {
    if set == 0 { 0 } else { 1 }
}

/// Returns the suite of a [Labeled] peer that holds `key`, under `scheme` and CUPS V1.
fn labeled_suite(key: ed25519::PublicKey, scheme: u8) -> Suite {
    SakeCupsSuite::named(key, sake::X25519, scheme, cups::Version::V1)
}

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
#[test_traced]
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
                    Sake::new(names[index].clone(), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE)
                        .with(signer, sake::X25519),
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

        // Registers with every peer the address and the key of every peer. Set 0 uses scheme 0
        // and later sets scheme 1, so the two keys of the name never share a scheme byte.
        let register = |nodes: &mut Vec<LabeledNode>, set: u64| {
            let scheme = labeled_scheme(set);
            let peers: Vec<_> = nodes
                .iter()
                .enumerate()
                .map(|(index, (key, port, _))| {
                    let address =
                        Address::Symmetric(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port));
                    (
                        names[index].clone(),
                        (address, labeled_suite(key.clone(), scheme)),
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
            labeled_suite(old.clone(), labeled_scheme(0))
        )));

        // A second node takes the name with a new key, and every peer registers it. The node that
        // holds the old key keeps running and hears of no later peer set.
        let _stale = nodes.remove(2);
        nodes.push(start(2, 50, port(1, 2)));
        let new = nodes[2].0.clone();
        register(&mut nodes, 1);
        exchange(&context, &world, 1, &everyone(&names)).await;

        // Peer 0 holds one connection to the name, under the new key. The holder of the old key can
        // connect to peer 0 under the name first, while peer 0 has no connection to the name, and
        // carry the messages above. A handshake under the new key can also be refused when both
        // ends dial at once, so count the connections still open.
        let open = |key: &ed25519::PublicKey, scheme: u8| {
            let connection = (
                names[0].clone(),
                names[2].clone(),
                labeled_suite(key.clone(), scheme),
            );
            let opened = used.lock().iter().filter(|c| **c == connection).count();
            let shut = closed
                .lock()
                .iter()
                .filter(|(l, p, s, _)| (l, p, s) == (&connection.0, &connection.1, &connection.2))
                .count();
            opened - shut
        };
        wait_for(
            &context,
            "peer 0 must hold one connection to the name, under the new key",
            || open(&new, labeled_scheme(1)) == 1 && open(&old, labeled_scheme(0)) == 0,
        )
        .await;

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
                    && *suite == labeled_suite(old.clone(), labeled_scheme(0))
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
                    && *suite == labeled_suite(old.clone(), labeled_scheme(0))
            })
        };
        while !(closed_old(&names[0]) && closed_old(&names[1])) {
            context.sleep(Duration::from_millis(100)).await;
        }

        // Wait until the holder of the old key has dialed each of the others twice. It holds one
        // reservation per peer, so the second dial starts only after the first ended. By then no
        // other peer may have accepted the old key, and no stage 3 message may have arrived as the
        // name's.
        let since = used.lock().len();
        let dials = dialed.lock().len();
        world.stage.store(3, Ordering::Relaxed);
        let redialed = || {
            let dialed = dialed.lock();
            names[..2].iter().all(|other| {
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
