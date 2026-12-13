//! Checks how a running `discovery` network moves its links when peer sets give a node a new key,
//! through the public API alone.
//!
//! Each node runs one handshake that holds every key it will use, and the sets it tracks pick the
//! keys. A link is identified by the pair of suites, one per end. A node dials a peer under its
//! candidate pairs in order, and a listener admits, before the handshake, exactly the pairs that
//! would replace its link:
//!
//! ```text
//!   set 0: A a0, B b0     set 1: A a1, B b0
//!
//!   A --(a0, b0)-- B      link
//!   A --(a1, b0)-> B      A dials the pair ahead of the link once it tracks set 1. B admits it
//!                         once it tracks set 1 too, and refuses it before the Syn until then
//!   A --(a1, b0)-- B      each end closes (a0, b0) after its own end of (a1, b0) is up
//! ```
//!
//! Every node runs its upgrader wrapped in [Logged], which logs one [Event] per dial, bouncer
//! answer, failed or completed handshake, closed connection, and address record signed or
//! verified. The tests read from it which end dialed, under which pair, and in which order.
//!
//! Names are labels: a suite gives a peer an Ed25519 key that its name does not encode, except
//! in the legacy tests, where a node is named by its key.

#[path = "common/logged.rs"]
mod logged;

use commonware_cryptography::{ChaCha20Poly1305, Signer as _, ed25519};
use commonware_cryptography_ml_kem::MlKem768;
use commonware_macros::{select, test_traced};
use commonware_p2p::{
    Manager as _, Receiver as _, Recipients, Sender as _, TrackedPeers,
    authenticated::discovery::{Config, Network, Oracle},
};
use commonware_runtime::{
    Clock as _, Handle, Listener as _, Metrics as _, Network as _, Quota, Runner as _,
    Spawner as _, Supervisor as _, deterministic,
};
use commonware_stream::{
    Entry as _, SakeCups, SakeCupsSuite, Upgrader as _,
    cups::{self, Cups},
    sake::{self, Sake},
};
use commonware_utils::{
    NZDuration, NZU32, NZUsize, NonZeroDuration,
    ordered::{Map, Set},
    sync::Mutex,
};
use logged::{Gates, Journal, Logged, Role, Session};
use rstest::rstest;
use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

const NAMESPACE: &[u8] = b"discovery_keys";
const MAX_MESSAGE_SIZE: u32 = 1_024;
const SYNCHRONY_BOUND: Duration = Duration::from_secs(5);
const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(10);

/// Minimum time between two reservations of one peer.
const COOLDOWN: Duration = Duration::from_millis(250);

/// Period at which a node sends a message to every peer it is connected to.
const BROADCAST: Duration = Duration::from_millis(100);

/// Longest gap allowed between two messages of one sender to one receiver while their link is up.
const MAX_GAP: Duration = Duration::from_secs(1);

/// Time a settled network is watched for: many cooldowns and dial periods.
const LONG: Duration = Duration::from_secs(30);

type Name = ed25519::PublicKey;
type Suite = SakeCupsSuite;
type Handshake = SakeCups<Name, ChaCha20Poly1305>;

/// Returns the Ed25519 key of `seed`.
fn key(seed: u64) -> ed25519::PrivateKey {
    ed25519::PrivateKey::from_seed(seed)
}

/// KEM a key of a handshake runs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kem {
    X25519,
    MlKem768,
}

/// Registry entry a peer set registers its peers under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    /// Ed25519 keys with X25519, named at SAKE V2 with the scheme byte.
    X(u8),
    /// Ed25519 keys with ML-KEM-768, named at SAKE V2 with the scheme byte.
    M(u8),
    /// Ed25519 keys with X25519, each peer named by its key, at SAKE V0 and CUPS V0.
    V0,
    /// Ed25519 keys with X25519, each peer named by its key, at SAKE V1 and CUPS V1.
    V1,
}

/// Returns the suite `entry` gives the peer holding the key of `seed`. A legacy suite gives the
/// key the name encodes and ignores `seed`.
fn suite(entry: Entry, seed: u64) -> Suite {
    let public = key(seed).public_key();
    match entry {
        Entry::X(scheme) => Suite::named(public, sake::X25519, scheme, cups::Version::V1),
        Entry::M(scheme) => Suite::named(public, MlKem768, scheme, cups::Version::V1),
        Entry::V0 => Suite::keyed::<Name, _>(sake::X25519, sake::Legacy::V0, cups::Version::V0),
        Entry::V1 => Suite::keyed::<Name, _>(sake::X25519, sake::Legacy::V1, cups::Version::V1),
    }
}

/// Suite of the key of `seed` under the entry most tests use: X25519 with scheme byte 1.
fn x(seed: u64) -> Suite {
    suite(Entry::X(1), seed)
}

/// Suite of the key of `seed` under a second entry: ML-KEM-768 with scheme byte 2.
fn m(seed: u64) -> Suite {
    suite(Entry::M(2), seed)
}

/// What a [Logged] upgrader saw.
type Event = logged::Event<Name, Suite>;

/// Oracle and tasks of a running node.
type Running = (Oracle<Name, Suite>, Vec<Handle<()>>);

/// A node of the test network.
struct Peer {
    name: Name,
    /// Handshake the node runs, unwrapped. It makes the entries the node registers sets under.
    handshake: Handshake,
    address: SocketAddr,
    running: Option<Running>,
}

/// How fast a node dials and how many handshakes it admits from one address.
#[derive(Clone, Copy)]
struct Pace {
    /// Time between two dials of a node, to any peer.
    dial_frequency: NonZeroDuration,
    /// Time before a node reserves a connection with the same peer again.
    cooldown: Duration,
    /// Handshakes a node admits from one IP address.
    per_ip: Quota,
}

impl Pace {
    /// Returns the pace of a node that admits one handshake a second from an address, dials
    /// on a 700ms tick, and may reserve a peer again after 100ms.
    fn tight() -> Self {
        Self::slow(700, 100)
    }

    /// Returns the pace of a node that admits one handshake a second from an address, dials
    /// on a tick of `tick` milliseconds, and may reserve a peer again after `cooldown`
    /// milliseconds.
    fn slow(tick: u64, cooldown: u64) -> Self {
        Self {
            dial_frequency: NZDuration!(Duration::from_millis(tick)),
            cooldown: Duration::from_millis(cooldown),
            per_ip: Quota::with_period(Duration::from_secs(1)).unwrap(),
        }
    }
}

/// Nodes of one test and what they logged.
struct Net {
    context: deterministic::Context,
    journal: Journal<Name, Suite>,
    /// Dials the upgraders hold before their handshake starts.
    gates: Gates<Name>,
    /// Namespace and message limit the network runs handshakes with, once a node has dialed.
    session: Session,
    /// Messages delivered, as (time, sender, receiver).
    delivered: Arc<Mutex<Vec<(SystemTime, Name, Name)>>>,
    /// Pace of each node started from now on.
    pace: Pace,
    /// Address nodes started from now on dial a bootstrapper at when it is not the address of
    /// that node, with the relay that listens there ([Self::relay]).
    relays: HashMap<usize, (SocketAddr, Handle<()>)>,
    peers: Vec<Peer>,
}

/// Returns the handshake of a node named `name` that holds each key of `keys`, added in order.
/// The key added last is the default key of its configuration.
fn handshake(name: Name, keys: &[(Kem, u64)]) -> Handshake {
    let mut handshake = Sake::new(name, SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE);
    for &(kem, seed) in keys {
        handshake = match kem {
            Kem::X25519 => handshake.with(key(seed), sake::X25519),
            Kem::MlKem768 => handshake.with(key(seed), MlKem768),
        };
    }
    Cups::new(handshake)
}

/// Returns a node named by the label of `seed` that holds the Ed25519 keys of `seeds` with
/// X25519.
fn labeled(seed: u64, seeds: &[u64]) -> (Name, Vec<(Kem, u64)>) {
    let keys = seeds.iter().map(|&seed| (Kem::X25519, seed)).collect();
    (key(seed).public_key(), keys)
}

/// Returns a node named by the label of `seed` that holds each Ed25519 key of `seeds` with both
/// X25519 and ML-KEM-768.
fn both(seed: u64, seeds: &[u64]) -> (Name, Vec<(Kem, u64)>) {
    let keys = seeds
        .iter()
        .flat_map(|&seed| [(Kem::X25519, seed), (Kem::MlKem768, seed)])
        .collect();
    (key(seed).public_key(), keys)
}

impl Net {
    /// Creates the nodes `specs` describes, none of them started.
    fn new(context: deterministic::Context, specs: Vec<(Name, Vec<(Kem, u64)>)>) -> Self {
        let peers = specs
            .into_iter()
            .enumerate()
            .map(|(index, (name, keys))| Peer {
                handshake: handshake(name.clone(), &keys),
                name,
                address: SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    10_000 + u16::try_from(index).unwrap(),
                ),
                running: None,
            })
            .collect();
        Self {
            context,
            journal: Journal::default(),
            gates: Gates::default(),
            session: Session::default(),
            delivered: Arc::default(),
            pace: Pace {
                dial_frequency: NZDuration!(Duration::from_millis(100)),
                cooldown: COOLDOWN,
                per_ip: Quota::per_second(NZU32!(1_024)),
            },
            relays: HashMap::new(),
            peers,
        }
    }

    fn name(&self, node: usize) -> Name {
        self.peers[node].name.clone()
    }

    /// Starts node `node`, tracking at most `tracked` peer sets and bootstrapping from each
    /// node of `bootstrappers` under its suite. The node sends a message to every connected
    /// peer each [BROADCAST] and logs every message it receives.
    fn start(&mut self, node: usize, bootstrappers: &[(usize, Suite)], tracked: usize) {
        let bootstrappers = bootstrappers
            .iter()
            .map(|(index, suite)| {
                let peer = &self.peers[*index];
                let address = self
                    .relays
                    .get(index)
                    .map_or(peer.address, |(relay, _)| *relay);
                (peer.name.clone(), address.into(), suite.clone())
            })
            .collect();
        let peer = &self.peers[node];
        let upgrader = Logged {
            inner: peer.handshake.clone(),
            journal: self.journal.clone(),
            gates: self.gates.clone(),
            session: self.session.clone(),
        };
        let mut config = Config::local(
            upgrader,
            NAMESPACE,
            peer.address,
            peer.address,
            bootstrappers,
            NZUsize!(8),
            MAX_MESSAGE_SIZE,
            NZUsize!(1_000),
        );
        config.peer_connection_cooldown = self.pace.cooldown;
        config.allowed_handshake_rate_per_ip = self.pace.per_ip;
        config.allowed_handshake_rate_per_subnet = Quota::per_second(NZU32!(1_024));
        config.dial_frequency = self.pace.dial_frequency;
        config.gossip_bit_vec_frequency = NZDuration!(Duration::from_secs(1));
        config.tracked_peer_sets = NZUsize!(tracked);
        let context = self
            .context
            .child("node")
            .with_attribute("index", node)
            .with_attribute("port", peer.address.port());
        let (mut network, oracle) = Network::new(context.child("network"), config);
        let (mut sender, mut receiver) = network.register(0, Quota::per_second(NZU32!(100)));
        let network = network.start();

        // Send to every connected peer until stopped.
        let broadcaster = context.child("broadcaster").spawn(|context| async move {
            loop {
                let _ = sender.send(Recipients::All, vec![0u8], true);
                context.sleep(BROADCAST).await;
            }
        });

        // Log the sender of every message received.
        let (name, delivered) = (peer.name.clone(), self.delivered.clone());
        let recorder = context.child("recorder").spawn(move |context| async move {
            while let Ok((from, _)) = receiver.recv().await {
                delivered
                    .lock()
                    .push((context.current(), from, name.clone()));
            }
        });
        self.peers[node].running = Some((oracle, vec![network, broadcaster, recorder]));
    }

    /// Makes nodes started from now on dial the bootstrapper `node` through a relay. The dials
    /// reach `node` after each of `delays` in turn ([logged::relay]).
    fn relay(&mut self, node: usize, delays: &[Duration]) {
        let target = self.peers[node].address;
        let mut listen = target;
        listen.set_port(target.port() + 1_000);
        let relay = logged::relay(self.context.child("relay"), listen, target, delays.to_vec());
        self.relays.insert(node, (listen, relay));
    }

    /// Stops node `node` and starts it again at a new address, as [Self::start] does. The node
    /// keeps its keys and tracks no peer set. The deterministic network never frees a bound
    /// port, so the node listens on another one.
    fn restart(&mut self, node: usize, bootstrappers: &[(usize, Suite)], tracked: usize) {
        let (_, tasks) = self.peers[node]
            .running
            .take()
            .expect("node must be running");
        for task in tasks {
            task.abort();
        }
        let address = &mut self.peers[node].address;
        address.set_port(address.port() + 100);
        self.start(node, bootstrappers, tracked);
    }

    /// Holds the next dial of node `local` to node `peer`, reserved, before its handshake starts,
    /// until the returned gate is opened.
    fn hold(&self, local: usize, peer: usize) -> Arc<AtomicBool> {
        self.gates.hold(self.name(local), self.name(peer))
    }

    /// Sends claims with the name of node `claimed` to the listener of node `target` every 50ms,
    /// from a third party that holds none of the keys of `claimed`. It dials under the suite
    /// `suite` of `target`, once a node has dialed. Each claim asks the bouncer of `target`
    /// about `claimed`, and `target` refuses the handshake before the Syn.
    fn spoof(&self, target: usize, claimed: usize, suite: Suite) -> Handle<()> {
        let handshake = handshake(self.name(claimed), &[(Kem::X25519, 99)]);
        let (address, name) = (self.peers[target].address, self.name(target));
        let session = self.session.clone();
        self.context
            .child("spoofer")
            .spawn(move |context| async move {
                loop {
                    context.sleep(Duration::from_millis(50)).await;
                    let Some((namespace, limit)) = session.lock().clone() else {
                        continue;
                    };
                    let Ok((sink, stream)) = context.dial(address).await else {
                        continue;
                    };
                    let _ = handshake
                        .clone()
                        .dial(
                            context.child("claim"),
                            &namespace,
                            limit,
                            name.clone(),
                            suite.clone(),
                            None,
                            stream,
                            sink,
                        )
                        .await;
                }
            })
    }

    /// Registers peer set `index` with node `node` under `entry`: each `(node, seed)` of
    /// `primary` and `secondary` with the key of `seed`. Each node creates the entry from its own
    /// handshake.
    fn track(
        &mut self,
        node: usize,
        index: u64,
        entry: Entry,
        primary: &[(usize, u64)],
        secondary: &[(usize, u64)],
    ) {
        let named = |peers: &[(usize, u64)]| {
            peers
                .iter()
                .map(|(peer, seed)| (self.peers[*peer].name.clone(), *seed))
                .collect::<Vec<_>>()
        };
        let (primary, secondary) = (named(primary), named(secondary));
        let keys = |peers: &[(Name, u64)]| {
            Map::from_iter_dedup(
                peers
                    .iter()
                    .map(|(name, seed)| (name.clone(), key(*seed).public_key())),
            )
        };
        let names = |peers: &[(Name, u64)]| {
            Set::from_iter_dedup(peers.iter().map(|(name, _)| name.clone()))
        };
        let peer = &mut self.peers[node];
        let handshake = &peer.handshake;
        let (oracle, _) = peer.running.as_mut().expect("node must be running");
        let _ = match entry {
            Entry::X(scheme) => oracle.track(
                index,
                handshake
                    .named::<Name, _>(sake::X25519, scheme, cups::Version::V1)
                    .peers(TrackedPeers::new(keys(&primary), keys(&secondary))),
            ),
            Entry::M(scheme) => oracle.track(
                index,
                handshake
                    .named::<Name, _>(MlKem768, scheme, cups::Version::V1)
                    .peers(TrackedPeers::new(keys(&primary), keys(&secondary))),
            ),
            Entry::V0 => oracle.track(
                index,
                handshake
                    .keyed::<Name, _>(sake::X25519, sake::Legacy::V0, cups::Version::V0)
                    .peers(TrackedPeers::new(names(&primary), names(&secondary))),
            ),
            Entry::V1 => oracle.track(
                index,
                handshake
                    .keyed::<Name, _>(sake::X25519, sake::Legacy::V1, cups::Version::V1)
                    .peers(TrackedPeers::new(names(&primary), names(&secondary))),
            ),
        };
    }

    /// Registers peer set `index` with each node of `nodes`, as [Self::track] does.
    fn track_all(
        &mut self,
        nodes: &[usize],
        index: u64,
        entry: Entry,
        primary: &[(usize, u64)],
        secondary: &[(usize, u64)],
    ) {
        for &node in nodes {
            self.track(node, index, entry, primary, secondary);
        }
    }

    /// Returns the number of events logged so far.
    fn mark(&self) -> usize {
        self.journal.lock().len()
    }

    /// Returns the events logged from position `since`.
    fn since(&self, since: usize) -> Vec<Event> {
        self.journal.lock()[since..].to_vec()
    }

    /// Returns the pairs (own suite, peer suite) of the connections node `local` holds open with
    /// node `peer`.
    fn links(&self, local: usize, peer: usize) -> Vec<(Suite, Suite)> {
        open(&self.journal.lock(), &self.name(local), &self.name(peer))
    }

    /// Waits until node `a` holds exactly one connection with node `b`, under own suite `own`
    /// and peer suite `suite`, and node `b` holds the same connection under the swapped pair.
    async fn linked(&self, a: usize, b: usize, own: &Suite, suite: &Suite) {
        let pair = (own.clone(), suite.clone());
        let swapped = (suite.clone(), own.clone());
        self.wait(
            &format!("node {a} must link with node {b} under {pair:?}"),
            || self.links(a, b) == [pair.clone()] && self.links(b, a) == [swapped.clone()],
        )
        .await;
    }

    /// Waits until `done` holds, checking every 100ms. Panics with `what` after a minute.
    async fn wait(&self, what: &str, mut done: impl FnMut() -> bool) {
        let deadline = self.context.current() + Duration::from_secs(60);
        while !done() {
            assert!(self.context.current() < deadline, "{what}");
            self.context.sleep(Duration::from_millis(100)).await;
        }
    }

    /// Returns the number of dials node `local` started to node `peer` from log position
    /// `since`.
    fn dials(&self, since: usize, local: usize, peer: usize) -> usize {
        self.dialed(since, local, peer).len()
    }

    /// Returns the (own suite, peer suite) of each dial node `local` started to node `peer` from
    /// log position `since`, in order.
    fn dialed(&self, since: usize, local: usize, peer: usize) -> Vec<(Option<Suite>, Suite)> {
        let (local, peer) = (self.name(local), self.name(peer));
        self.since(since)
            .into_iter()
            .filter_map(|event| match event {
                Event::Dial {
                    local: l,
                    peer: p,
                    suite,
                    own,
                } if l == local && p == peer => Some((own, suite)),
                _ => None,
            })
            .collect()
    }

    /// Returns the connections that opened at node `local` with node `peer` from log position
    /// `since`, as (own suite, peer suite, whether `local` dialed).
    fn ups(&self, since: usize, local: usize, peer: usize) -> Vec<(Suite, Suite, bool)> {
        let (local, peer) = (self.name(local), self.name(peer));
        self.since(since)
            .into_iter()
            .filter_map(|event| match event {
                Event::Open(link) if link.local == local && link.peer == peer => {
                    Some((link.own, link.suite, link.role == Role::Dialer))
                }
                _ => None,
            })
            .collect()
    }

    /// Returns the connections that closed at any node from log position `since`, as (local,
    /// peer, own suite, peer suite).
    fn downs(&self, since: usize) -> Vec<(Name, Name, Suite, Suite)> {
        self.since(since)
            .into_iter()
            .filter_map(|event| match event {
                Event::Close(link) => Some((link.local, link.peer, link.own, link.suite)),
                _ => None,
            })
            .collect()
    }

    /// Returns the error of each handshake node `local` failed to listen to from log position
    /// `since` for a dial that claimed to come from node `peer`.
    fn refused(&self, since: usize, local: usize, peer: usize) -> Vec<String> {
        let (local, peer) = (self.name(local), self.name(peer));
        self.since(since)
            .into_iter()
            .filter_map(|event| match event {
                Event::Fail {
                    local: l,
                    role: Role::Listener,
                    peer: Some(p),
                    error,
                    ..
                } if l == local && p == peer => Some(error),
                _ => None,
            })
            .collect()
    }

    /// Returns the (own suite, peer suite) of each dial of node `local` to node `peer` that failed
    /// from log position `since`.
    fn failed(
        &self,
        since: usize,
        local: usize,
        peer: usize,
    ) -> Vec<(Option<Suite>, Option<Suite>)> {
        let (local, peer) = (self.name(local), self.name(peer));
        self.since(since)
            .into_iter()
            .filter_map(|event| match event {
                Event::Fail {
                    local: l,
                    role: Role::Dialer,
                    peer: Some(p),
                    suite,
                    own,
                    ..
                } if l == local && p == peer => Some((own, suite)),
                _ => None,
            })
            .collect()
    }

    /// Returns each answer of the bouncer of node `local` to a dial of node `peer` from log
    /// position `since`.
    fn admitted(
        &self,
        since: usize,
        local: usize,
        peer: usize,
    ) -> Vec<Vec<(Suite, Option<Suite>)>> {
        let (local, peer) = (self.name(local), self.name(peer));
        self.since(since)
            .into_iter()
            .filter_map(|event| match event {
                Event::Answer {
                    local: l,
                    peer: p,
                    admission,
                } if l == local && p == peer => Some(admission.pairs),
                _ => None,
            })
            .collect()
    }

    /// Returns the position in the log of the first record of node `name` that node `local`
    /// verified under `suite` from log position `since`.
    fn verified(&self, since: usize, local: usize, name: usize, suite: &Suite) -> Option<usize> {
        let (local, name) = (self.name(local), self.name(name));
        self.since(since)
            .into_iter()
            .position(|event| {
                matches!(event, Event::Verified { local: l, name: n, suite: Some(s), valid: true }
                    if l == local && n == name && s == *suite)
            })
            .map(|position| since + position)
    }

    /// Checks that no node failed to verify an address record. A record that fails closes the
    /// connection that carried it.
    fn all_records_verify(&self) {
        for event in self.since(0) {
            if let Event::Verified { valid: false, .. } = event {
                panic!("every record an honest node sends must verify: {event:?}");
            }
        }
    }

    /// Returns the value of the counter `metric` of node `node` for node `peer`, read from the
    /// metrics of the runtime.
    fn counter(&self, node: usize, metric: &str, peer: usize) -> u64 {
        let (index, peer) = (
            format!("index=\"{node}\""),
            format!("peer=\"{}\"", self.name(peer)),
        );
        self.context
            .encode()
            .lines()
            .filter(|line| {
                line.contains(metric)
                    && line.contains("_total")
                    && line.contains(&index)
                    && line.contains(&peer)
            })
            .filter_map(|line| line.split_whitespace().last()?.parse::<u64>().ok())
            .sum()
    }

    /// Checks that nodes `a` and `b` received messages from each other with no gap longer than
    /// [MAX_GAP] from `start` to now.
    fn flowing(&self, a: usize, b: usize, start: SystemTime) {
        let end = self.context.current();
        for (from, to) in [(a, b), (b, a)] {
            let (sender, receiver) = (self.name(from), self.name(to));
            let mut last = start;
            let mut gap = Duration::ZERO;
            for (time, f, t) in self.delivered.lock().iter() {
                if *f != sender || *t != receiver || *time < start {
                    continue;
                }
                gap = gap.max(time.duration_since(last).unwrap());
                last = *time;
            }
            gap = gap.max(end.duration_since(last).unwrap());
            assert!(
                gap <= MAX_GAP,
                "node {to} must keep receiving from node {from}, went {gap:?} without"
            );
        }
    }

    /// Checks that each end of the link of nodes `a` and `b` held an open connection at every
    /// point from log position `since`.
    fn never_down(&self, since: usize, a: usize, b: usize) {
        let journal = self.journal.lock();
        for (local, peer) in [(a, b), (b, a)] {
            let (local, peer) = (self.name(local), self.name(peer));
            let mut count = open(&journal[..since], &local, &peer).len();
            assert!(count > 0, "the link must be up at the start");
            for event in &journal[since..] {
                match event {
                    Event::Open(link) if link.local == local && link.peer == peer => count += 1,
                    Event::Close(link) if link.local == local && link.peer == peer => {
                        count -= 1;
                        assert!(count > 0, "the link must never go down: {event:?}");
                    }
                    _ => {}
                }
            }
        }
    }

    /// Checks that the link of nodes `a` and `b` moved once from the pair `old` to the pair
    /// `new`, both as node `a` sees them, from log position `since`. Each end opened one
    /// connection under `new`, closed its connection under `old` after that, and closed nothing
    /// else. The link never went down meanwhile.
    fn moved_once(
        &self,
        since: usize,
        a: usize,
        b: usize,
        old: (&Suite, &Suite),
        new: (&Suite, &Suite),
    ) {
        self.never_down(since, a, b);
        let events = self.since(since);
        for (local, peer, old, new) in [(a, b, old, new), (b, a, (old.1, old.0), (new.1, new.0))] {
            let (l, p) = (self.name(local), self.name(peer));
            let ups: Vec<_> = events
                .iter()
                .enumerate()
                .filter(|(_, event)| {
                    matches!(event, Event::Open(link)
                        if link.local == l && link.peer == p && link.own == *new.0
                            && link.suite == *new.1)
                })
                .map(|(position, _)| position)
                .collect();
            assert_eq!(
                ups.len(),
                1,
                "node {local} must open one connection with node {peer} under the new pair"
            );
            let downs: Vec<_> = events
                .iter()
                .enumerate()
                .filter_map(|(position, event)| match event {
                    Event::Close(link) if link.local == l && link.peer == p => {
                        Some((position, &link.own, &link.suite))
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(
                downs.len(),
                1,
                "node {local} must close one connection with node {peer}"
            );
            let (position, own, suite) = downs[0];
            assert_eq!((own, suite), old, "node {local} must close the old pair");
            assert!(
                ups[0] < position,
                "node {local} must open the new pair before it closes the old one"
            );
        }
    }

    /// Checks that the link of nodes `a` and `b` moved from the pair `old` to the pair `new`,
    /// both as node `a` sees them, from log position `since`, where both ends may dial a
    /// replacement at once. Each end closed its connection under `old` only after a connection
    /// under `new` had opened at that end, and holds one connection now, under `new`.
    ///
    /// When both ends dial at once, one end can install a replacement that the other end turns
    /// down. The new connection closes, the old one with it, and the pair connects again after
    /// the cooldown, under any of its candidate pairs, before it moves to `new`. So this checks
    /// only the first close of `old` at each end. [Self::moved_once] checks a move where only
    /// one end dials.
    fn moved(
        &self,
        since: usize,
        a: usize,
        b: usize,
        old: (&Suite, &Suite),
        new: (&Suite, &Suite),
    ) {
        let events = self.since(since);
        for (end, other, old, new) in [(a, b, old, new), (b, a, (old.1, old.0), (new.1, new.0))] {
            let (l, p) = (self.name(end), self.name(other));
            let opened = events.iter().position(|event| {
                matches!(event, Event::Open(link)
                    if link.local == l && link.peer == p && (&link.own, &link.suite) == new)
            });
            let closed = events.iter().position(|event| {
                matches!(event, Event::Close(link)
                    if link.local == l && link.peer == p && (&link.own, &link.suite) == old)
            });
            let (opened, closed) = (
                opened.expect("each end must open the new pair"),
                closed.expect("each end must close the old pair"),
            );
            assert!(
                opened < closed,
                "node {end} must open the new pair before it closes the old one"
            );
            let left = (new.0.clone(), new.1.clone());
            assert_eq!(
                self.links(end, other),
                [left],
                "node {end} must hold the new pair"
            );
        }
    }

    /// Accepts connections at the address of node `node` and drops each at once, as the host of a
    /// node that is down does.
    fn hole(&self, node: usize) -> Handle<()> {
        let address = self.peers[node].address;
        self.context.child("hole").spawn(move |context| async move {
            let mut listener = context.bind(address).await.unwrap();
            while let Ok((_, sink, stream)) = listener.accept().await {
                drop((sink, stream));
            }
        })
    }

    /// Dials node `node` outside of any network with `handshake`, under `suite` and own suite
    /// `own`, and returns the own suite the connection used or the error of the dial.
    async fn probe(
        &self,
        handshake: Handshake,
        node: usize,
        suite: Suite,
        own: Option<Suite>,
    ) -> Result<Suite, String> {
        let (namespace, limit) = self
            .session
            .lock()
            .clone()
            .expect("a node must have dialed");
        let (sink, stream) = self.context.dial(self.peers[node].address).await.unwrap();
        let dial = handshake.dial(
            self.context.child("probe"),
            &namespace,
            limit,
            self.name(node),
            suite,
            own,
            stream,
            sink,
        );
        select! {
            dialed = dial => dialed.map(|(own, _, _)| own).map_err(|err| format!("{err:?}")),
            _ = self.context.sleep(Duration::from_secs(30)) => Err("timed out".into()),
        }
    }

    /// Waits [LONG] and checks that nodes `a` and `b` started no dial of each other, and that no
    /// connection opened or closed anywhere.
    async fn quiet(&self, a: usize, b: usize) {
        let since = self.mark();
        self.context.sleep(LONG).await;
        assert_eq!(
            self.dials(since, a, b),
            0,
            "node {a} must not dial node {b}"
        );
        assert_eq!(
            self.dials(since, b, a),
            0,
            "node {b} must not dial node {a}"
        );
        for event in self.since(since) {
            assert!(
                !matches!(event, Event::Open(_) | Event::Close(_)),
                "no connection may open or close: {event:?}"
            );
        }
    }
}

/// Returns the pairs (own suite, peer suite) of the connections `local` holds open with `peer`
/// after the events of `journal`.
fn open(journal: &[Event], local: &Name, peer: &Name) -> Vec<(Suite, Suite)> {
    let mut open = Vec::new();
    for event in journal {
        match event {
            Event::Open(link) if link.local == *local && link.peer == *peer => {
                open.push((link.own.clone(), link.suite.clone()));
            }
            Event::Close(link) if link.local == *local && link.peer == *peer => {
                let position = open
                    .iter()
                    .position(|(o, s)| *o == link.own && *s == link.suite)
                    .expect("a connection must open before it closes");
                open.remove(position);
            }
            _ => {}
        }
    }
    open
}

/// Returns `true` if `error` is a refusal the listener makes before it reads the Syn.
fn before_syn(error: &str) -> bool {
    [
        "PeerRejected",
        "UnacceptedScheme",
        "UnacceptedKey",
        "UnacceptedPair",
        "UnheldKey",
    ]
    .iter()
    .any(|kind| error.starts_with(kind))
}

/// Runs `test` on a deterministic runtime seeded with `seed`.
fn run<F: Future<Output = ()>>(seed: u64, test: impl FnOnce(deterministic::Context) -> F) {
    let config = deterministic::Config::default()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(900)));
    deterministic::Runner::new(config).start(test);
}

/// Indexes of the nodes. A holds keys 10 to 12, B keys 20 to 22, and C keys 30 and 31.
const A: usize = 0;
const B: usize = 1;
const C: usize = 2;
const D: usize = 3;

/// A set gives node A a new key under the same scheme byte. Its links move to the new pair
/// without a restart, each end closes the old connection only after its end of the new one is
/// up, and the link of B and C stays and carries messages. Evicting the old set closes nothing.
/// Every record verifies, and a node that starts later learns A's record under the new key from
/// gossip alone.
#[test_traced]
fn key_change_within_one_byte_moves_links_online() {
    run(1, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![
                labeled(100, &[10, 11]),
                labeled(101, &[20]),
                labeled(102, &[30]),
                labeled(103, &[40]),
            ],
        );

        // Set 0 names A, B, and C under their first keys. B and C bootstrap from A.
        net.start(A, &[], 2);
        net.start(B, &[(A, x(10))], 2);
        net.start(C, &[(A, x(10))], 2);
        let set0 = [(A, 10), (B, 20), (C, 30)];
        net.track_all(&[A, B, C], 0, Entry::X(1), &set0, &[]);
        net.linked(A, B, &x(10), &x(20)).await;
        net.linked(A, C, &x(10), &x(30)).await;
        net.linked(B, C, &x(20), &x(30)).await;

        // Set 1 gives A its key 11 under the same byte. A's links move to it.
        let (since, start) = (net.mark(), context.current());
        let set1 = [(A, 11), (B, 20), (C, 30)];
        net.track_all(&[A, B, C], 1, Entry::X(1), &set1, &[]);
        net.linked(A, B, &x(11), &x(20)).await;
        net.linked(A, C, &x(11), &x(30)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved(since, A, B, (&x(10), &x(20)), (&x(11), &x(20)));
        net.moved(since, A, C, (&x(10), &x(30)), (&x(11), &x(30)));
        net.flowing(B, C, start);
        assert!(
            net.ups(since, B, C).is_empty(),
            "the link of B and C must stay"
        );

        // B and C verify A's greeting under the new key.
        assert!(net.verified(since, B, A, &x(11)).is_some());
        assert!(net.verified(since, C, A, &x(11)).is_some());

        // Set 2 repeats set 1 and evicts set 0. Nothing closes and nobody dials, and messages
        // flow.
        let (since, start) = (net.mark(), context.current());
        net.track_all(&[A, B, C], 2, Entry::X(1), &set1, &[]);
        net.quiet(A, B).await;
        net.flowing(A, B, start);
        net.flowing(A, C, start);
        assert_eq!(net.dials(since, A, C) + net.dials(since, C, A), 0);
        assert_eq!(net.dials(since, B, C) + net.dials(since, C, B), 0);

        // Node D starts from B alone, as a secondary peer that nobody dials. It learns A's
        // address, signed under A's new key, from B's gossip and then dials A.
        let since = net.mark();
        net.start(D, &[(B, x(20))], 2);
        net.track_all(&[A, B, C, D], 3, Entry::X(1), &set1, &[(D, 40)]);
        net.linked(D, A, &x(40), &x(11)).await;
        let learned = net
            .verified(since, D, A, &x(11))
            .expect("D must verify A's record under its new key");
        let dialed = net.since(since).iter().position(|event| {
            matches!(event, Event::Dial { local, peer, .. }
                if *local == net.name(D) && *peer == net.name(A))
        });
        assert!(learned < since + dialed.expect("D must dial A"));
        assert_eq!(net.dials(since, A, D), 0, "A must not dial D");
        net.all_records_verify();
    });
}

/// One set gives every node a new key under the same scheme byte. Every link moves to the new
/// pair, and then nobody dials again.
#[test_traced]
fn every_node_changes_key_in_one_set() {
    run(2, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![
                labeled(100, &[10, 11]),
                labeled(101, &[20, 21]),
                labeled(102, &[30, 31]),
            ],
        );
        net.start(A, &[], 2);
        net.start(B, &[(A, x(10))], 2);
        net.start(C, &[(A, x(10))], 2);
        net.track_all(
            &[A, B, C],
            0,
            Entry::X(1),
            &[(A, 10), (B, 20), (C, 30)],
            &[],
        );
        net.linked(A, B, &x(10), &x(20)).await;
        net.linked(A, C, &x(10), &x(30)).await;
        net.linked(B, C, &x(20), &x(30)).await;

        // Set 1 gives every node its second key.
        let since = net.mark();
        net.track_all(
            &[A, B, C],
            1,
            Entry::X(1),
            &[(A, 11), (B, 21), (C, 31)],
            &[],
        );
        net.linked(A, B, &x(11), &x(21)).await;
        net.linked(A, C, &x(11), &x(31)).await;
        net.linked(B, C, &x(21), &x(31)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved(since, A, B, (&x(10), &x(20)), (&x(11), &x(21)));
        net.moved(since, A, C, (&x(10), &x(30)), (&x(11), &x(31)));
        net.moved(since, B, C, (&x(20), &x(30)), (&x(21), &x(31)));

        // Nobody dials once every link runs under the newest pair, and messages flow.
        let (since, start) = (net.mark(), context.current());
        net.quiet(A, B).await;
        for (a, b) in [(A, B), (A, C), (B, C)] {
            net.flowing(a, b, start);
        }
        for (a, b) in [(A, C), (C, A), (B, C), (C, B)] {
            assert_eq!(net.dials(since, a, b), 0, "node {a} must not dial node {b}");
        }
        net.all_records_verify();
    });
}

/// A set names only node A, under its new key. Whichever end learns it first, the other end
/// refuses its dials before the Syn until it learns the set too. Then the link moves to
/// (a1, b0), and nobody dials again.
#[rstest]
#[case::changing_node_learns_first(A, 3)]
#[case::its_peer_learns_first(B, 4)]
#[test_traced]
fn own_key_change_moves_link(#[case] first: usize, #[case] seed: u64) {
    run(seed, move |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(100, &[10, 11]), labeled(101, &[20])],
        );
        net.start(A, &[], 2);
        net.start(B, &[(A, x(10))], 2);
        net.track_all(&[A, B], 10, Entry::X(1), &[(A, 10), (B, 20)], &[]);
        net.linked(A, B, &x(10), &x(20)).await;

        // Set 11 names A alone. One end learns it a few seconds before the other, which refuses its
        // dials before the Syn meanwhile.
        let (since, start) = (net.mark(), context.current());
        let second = if first == A { B } else { A };
        net.track(first, 11, Entry::X(1), &[(A, 11)], &[]);
        context.sleep(Duration::from_secs(3)).await;
        assert!(net.downs(since).is_empty(), "the link must stay");
        let refused = net.refused(since, second, first);
        assert!(
            !refused.is_empty(),
            "node {second} must refuse the dials of node {first}"
        );
        assert!(refused.iter().all(|error| before_syn(error)), "{refused:?}");
        net.never_down(since, A, B);
        net.flowing(A, B, start);

        // The second end learns set 11 and either end may move the link.
        net.track(second, 11, Entry::X(1), &[(A, 11)], &[]);
        net.linked(A, B, &x(11), &x(20)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved(since, A, B, (&x(10), &x(20)), (&x(11), &x(20)));

        // B verifies A's record under its new key, and every record verifies.
        assert!(net.verified(since, B, A, &x(11)).is_some());
        net.all_records_verify();
        let start = context.current();
        net.quiet(A, B).await;
        net.flowing(A, B, start);
    });
}

/// A set names only node A, under its new key, and node B tracks only the old set. A's
/// replacement dials fail without closing the link, and are counted. Once B learns the new set
/// the link moves.
#[test_traced]
fn own_key_change_waits_for_a_peer_that_tracks_only_the_old_set() {
    run(5, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(100, &[10, 11]), labeled(101, &[20])],
        );
        net.start(A, &[], 2);
        net.start(B, &[(A, x(10))], 2);
        net.track_all(&[A, B], 10, Entry::X(1), &[(A, 10), (B, 20)], &[]);
        net.linked(A, B, &x(10), &x(20)).await;

        // A tracks set 11 and B does not. A keeps trying (a1, b0) and B refuses each try before
        // the Syn. The link stays and messages flow.
        let (since, start) = (net.mark(), context.current());
        net.track(A, 11, Entry::X(1), &[(A, 11)], &[]);
        context.sleep(Duration::from_secs(5)).await;
        let failures = net.counter(A, "replacement_failures", B);
        assert!(failures >= 2, "A's failed replacements must be counted");
        let dialed = net.dialed(since, A, B);
        assert!(
            dialed.iter().all(|dial| *dial == (Some(x(11)), x(20))),
            "{dialed:?}"
        );
        let refused = net.refused(since, B, A);
        assert_eq!(refused.len(), dialed.len());
        assert!(refused.iter().all(|error| before_syn(error)), "{refused:?}");
        assert!(net.downs(since).is_empty(), "no connection may close");
        net.flowing(A, B, start);
        context.sleep(Duration::from_secs(5)).await;
        assert!(net.counter(A, "replacement_failures", B) > failures);
        net.never_down(since, A, B);
        net.flowing(A, B, start);

        // B learns set 11 and either end may move the link.
        net.track(B, 11, Entry::X(1), &[(A, 11)], &[]);
        net.linked(A, B, &x(11), &x(20)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved(since, A, B, (&x(10), &x(20)), (&x(11), &x(20)));
        net.all_records_verify();
        let start = context.current();
        net.quiet(A, B).await;
        net.flowing(A, B, start);
    });
}

/// Sets 20 and 21 give both nodes the same keys under two entries. The link is replaced under
/// the second entry.
#[test_traced]
fn entry_change_with_the_same_keys_replaces_link() {
    run(6, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![both(100, &[10]), both(101, &[20])],
        );
        net.start(A, &[], 2);
        net.start(B, &[(A, x(10))], 2);
        net.track_all(&[A, B], 20, Entry::X(1), &[(A, 10), (B, 20)], &[]);
        net.linked(A, B, &x(10), &x(20)).await;
        let since = net.mark();
        net.track_all(&[A, B], 21, Entry::M(2), &[(A, 10), (B, 20)], &[]);
        net.linked(A, B, &m(10), &m(20)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved(since, A, B, (&x(10), &x(20)), (&m(10), &m(20)));
        net.all_records_verify();
        let start = context.current();
        net.quiet(A, B).await;
        net.flowing(A, B, start);
    });
}

/// Node B is behind and dials node A, which is ahead and never dials B (B is a secondary
/// peer). B dials the old pair it knows and A answers it. Once B learns the newest set the link
/// moves to the newest pair once, and then nobody dials. `entry` is the entry of the newest set.
#[rstest]
#[case::across_a_key_change(Entry::X(1), 7)]
#[case::across_an_entry_change(Entry::M(2), 8)]
#[test_traced]
fn behind_node_dials_ahead_node(#[case] entry: Entry, #[case] seed: u64) {
    run(seed, move |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![both(100, &[10, 11]), both(101, &[20, 21])],
        );
        let new = |seed| suite(entry, seed);

        // A tracks both sets before B starts with the old one alone.
        net.start(A, &[], 2);
        net.track(A, 0, Entry::X(1), &[(A, 10)], &[(B, 20)]);
        net.track(A, 1, entry, &[(A, 11)], &[(B, 21)]);
        net.start(B, &[(A, x(10))], 2);
        net.track(B, 0, Entry::X(1), &[(A, 10)], &[(B, 20)]);
        net.linked(A, B, &x(10), &x(20)).await;
        assert_eq!(
            net.ups(0, B, A),
            [(x(20), x(10), true)],
            "B must dial the old pair"
        );
        assert_eq!(net.dials(0, A, B), 0, "A must not dial B");

        // B learns the newest set and moves the link to the newest pair.
        let (since, start) = (net.mark(), context.current());
        net.track(B, 1, entry, &[(A, 11)], &[(B, 21)]);
        net.linked(A, B, &new(11), &new(21)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved_once(since, A, B, (&x(10), &x(20)), (&new(11), &new(21)));
        assert_eq!(net.ups(since, B, A), [(new(21), new(11), true)]);
        net.flowing(A, B, start);
        net.all_records_verify();
        net.quiet(A, B).await;
        assert_eq!(net.dials(0, A, B), 0, "A must not dial B");
    });
}

/// Node A is ahead and dials node B, which is behind and never dials A (A is a secondary
/// peer). B refuses A's first dial, under the newest pair, before the Syn, and A's next dial,
/// under the older pair, connects. Once B learns the newest set the link moves to the newest
/// pair once, and then nobody dials. `entry` is the entry of the newest set, and `refusal` the
/// error B refuses the first dial with.
#[rstest]
#[case::across_a_key_change(Entry::X(1), "UnacceptedKey", 9)]
#[case::across_an_entry_change(Entry::M(2), "UnacceptedScheme(Some(2))", 10)]
#[test_traced]
fn ahead_node_falls_back_to_the_older_pair(
    #[case] entry: Entry,
    #[case] refusal: &'static str,
    #[case] seed: u64,
) {
    run(seed, move |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![both(100, &[10, 11]), both(101, &[20, 21])],
        );
        let new = |seed| suite(entry, seed);

        // B tracks the old set alone. A starts with both sets and bootstraps from B.
        net.start(B, &[], 2);
        net.track(B, 0, Entry::X(1), &[(B, 20)], &[(A, 10)]);
        net.start(A, &[(B, x(20))], 2);
        net.track(A, 0, Entry::X(1), &[(B, 20)], &[(A, 10)]);
        net.track(A, 1, entry, &[(B, 21)], &[(A, 11)]);
        net.linked(A, B, &x(10), &x(20)).await;
        let dialed = net.dialed(0, A, B);
        assert_eq!(
            dialed[..2],
            [(Some(new(11)), new(21)), (Some(x(10)), x(20))]
        );
        let refused = net.refused(0, B, A);
        assert!(refused[0].starts_with(refusal), "{refused:?}");
        assert_eq!(
            net.ups(0, A, B),
            [(x(10), x(20), true)],
            "A's second dial must connect"
        );
        assert_eq!(net.dials(0, B, A), 0, "B must not dial A");

        // B learns the newest set and A moves the link to the newest pair.
        let (since, start) = (net.mark(), context.current());
        net.track(B, 1, entry, &[(B, 21)], &[(A, 11)]);
        net.linked(A, B, &new(11), &new(21)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved_once(since, A, B, (&x(10), &x(20)), (&new(11), &new(21)));
        assert_eq!(net.ups(since, A, B), [(new(11), new(21), true)]);
        net.flowing(A, B, start);
        net.all_records_verify();
        net.quiet(A, B).await;
        assert_eq!(net.dials(0, B, A), 0, "B must not dial A");
    });
}

/// Node A reaches node B although B admits fewer handshakes from A's address than the cooldown
/// lets A dial. Every node admits one handshake a second from an address, dials on a 700ms tick
/// and may reserve a peer again after 100ms ([Pace::tight]). B tracks the old set alone and
/// never dials A, a secondary peer. A bootstraps from B and links under the old pair, and
/// messages flow.
///
/// A node with several pairs to dial a peer under does not dial that peer again before a
/// listener with its own settings would admit another handshake:
///
/// ```text
///   dials spaced by the second A admits a handshake in: each dial of A is admitted
///   0 ms       (new, new)   admitted, refused: B does not know the new keys
///   1400 ms    (old, old)   admitted, connects
///
///   dials spaced by the cooldown alone: A dials on every tick, B admits every second dial
///   0 ms       (new, new)   admitted, refused
///   700 ms     (old, old)   dropped, less than a second after an admitted dial
///   1400 ms    (new, new)   admitted, refused
///   2100 ms    (old, old)   dropped, and so on: the pair B admits is never tried in time
/// ```
#[rstest]
// A tracks both sets and falls back to the old pair.
#[case::ahead(true, 38)]
// A tracks the old set alone. Its one pair connects at the first dial, as without a quota.
#[case::one_pair(false, 39)]
#[test_traced]
fn node_reaches_a_peer_that_admits_few_handshakes(#[case] ahead: bool, #[case] seed: u64) {
    run(seed, move |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(100, &[10, 11]), labeled(101, &[20, 21])],
        );
        net.pace = Pace::tight();

        // B tracks the old set alone. A bootstraps from B.
        net.start(B, &[], 2);
        net.track(B, 0, Entry::X(1), &[(B, 20)], &[(A, 10)]);
        net.start(A, &[(B, x(20))], 2);
        net.track(A, 0, Entry::X(1), &[(B, 20)], &[(A, 10)]);
        if ahead {
            net.track(A, 1, Entry::X(1), &[(B, 21)], &[(A, 11)]);
        }
        net.linked(A, B, &x(10), &x(20)).await;
        let start = context.current();
        context.sleep(Duration::from_secs(2)).await;
        net.flowing(A, B, start);

        // A dialed its newest pair first and linked at its next dial. Later dials of A are for
        // the new pair, to replace the link. B never dialed.
        let dialed = net.dialed(0, A, B);
        let old = (Some(x(10)), x(20));
        if ahead {
            assert_eq!(dialed[..2], [(Some(x(11)), x(21)), old]);
        } else {
            assert_eq!(dialed, [old]);
        }
        assert_eq!(net.dials(0, B, A), 0, "B must not dial A");
    });
}

/// Node A reaches node B, which admits few handshakes, when its dials take uneven time to
/// arrive. B tracks the old set alone and never dials A, a secondary peer. A tracks both sets,
/// bootstraps from B through a relay, and links under the old pair ([Pace::slow]).
///
/// A node measures the time to its next dial of a peer with several pairs from the end of its
/// last failed dial. The listener charged its quota before that dial ended, however long the
/// dial took to arrive:
///
/// ```text
///   the first case: B admits one handshake a second, A dials on a 340ms tick with a
///   cooldown of 10ms, and the dials of A reach B after 45ms and 5ms in turn
///
///   next dial a second after the last dial ended: B has refilled when it arrives
///   A dials     pair         B checks    result
///   0 ms        (new, new)   45 ms       admitted, refused: A sees its dial end after 45ms
///   1360 ms     (old, old)   1365 ms     admitted, connects
///
///   next dial a second after the last dial was reserved: B drops the old pair every time
///   0 ms        (new, new)   45 ms       admitted, refused: B admits again from 1045 ms
///   1020 ms     (old, old)   1025 ms     dropped, 20ms early
///   2040 ms     (new, new)   2085 ms     admitted, refused: B admits again from 3085 ms
///   3060 ms     (old, old)   3065 ms     dropped, and so on
/// ```
#[rstest]
// Three ticks take 20ms more than the second in which B admits no other handshake.
#[case::short_margin(340, 10, [45, 5])]
// One tick takes 120ms more than that second, and every other dial takes 190ms longer to
// arrive. A dial of the old pair made one tick after the new pair was reserved arrives 930ms
// after B admitted the new pair.
#[case::long_delay(1_120, 100, [200, 10])]
#[test_traced]
fn node_reaches_a_peer_its_dials_reach_after_uneven_delays(
    #[case] tick: u64,
    #[case] cooldown: u64,
    #[case] delays: [u64; 2],
) {
    run(40, move |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(100, &[10, 11]), labeled(101, &[20, 21])],
        );
        net.pace = Pace::slow(tick, cooldown);
        let delays = delays.map(Duration::from_millis);
        net.relay(B, &delays);

        // B tracks the old set alone. A tracks both sets and bootstraps from B.
        net.start(B, &[], 2);
        net.track(B, 0, Entry::X(1), &[(B, 20)], &[(A, 10)]);
        net.start(A, &[(B, x(20))], 2);
        net.track(A, 0, Entry::X(1), &[(B, 20)], &[(A, 10)]);
        net.track(A, 1, Entry::X(1), &[(B, 21)], &[(A, 11)]);
        net.linked(A, B, &x(10), &x(20)).await;
        let start = context.current();
        context.sleep(Duration::from_secs(2)).await;
        net.flowing(A, B, start);

        // A dialed its newest pair first and linked at its next dial. B never dialed.
        let dialed = net.dialed(0, A, B);
        assert_eq!(dialed[..2], [(Some(x(11)), x(21)), (Some(x(10)), x(20))]);
        assert_eq!(net.dials(0, B, A), 0, "B must not dial A");
    });
}

/// Node B is down. Node A dials it under its candidate pairs in turn, newest first, and its
/// link with node C stays as it is.
#[test_traced]
fn dials_to_a_down_peer_cycle_through_the_candidate_pairs() {
    run(11, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![
                labeled(100, &[10, 11]),
                labeled(101, &[20, 21]),
                labeled(102, &[30, 31]),
            ],
        );
        let _hole = net.hole(B);
        net.start(A, &[(B, x(20))], 2);
        net.start(C, &[(A, x(10))], 2);
        for node in [A, C] {
            net.track(node, 0, Entry::X(1), &[(A, 10), (B, 20), (C, 30)], &[]);
            net.track(node, 1, Entry::X(1), &[(A, 11), (B, 21), (C, 31)], &[]);
        }
        net.linked(A, C, &x(11), &x(31)).await;
        let (since, start) = (net.mark(), context.current());
        context.sleep(Duration::from_secs(5)).await;
        let dialed = net.dialed(0, A, B);
        assert!(dialed.len() >= 6, "A must keep dialing B");
        for (index, dial) in dialed.iter().enumerate() {
            let expected = if index % 2 == 0 {
                (Some(x(11)), x(21))
            } else {
                (Some(x(10)), x(20))
            };
            assert_eq!(*dial, expected, "dial {index} of A");
        }
        assert!(net.ups(since, A, C).is_empty() && net.downs(0).is_empty());
        net.flowing(A, C, start);
    });
}

/// Set 1 gives node A a new key. Node B learns it first and dials (b0, a1). A tracks only
/// set 0, refuses that dial before the Syn, and the link stays. Once A learns set 1 the link
/// moves.
#[test_traced]
fn dial_under_a_key_the_listener_has_not_learned_is_refused_before_the_syn() {
    run(12, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(100, &[10, 11]), labeled(101, &[20])],
        );
        net.start(A, &[], 2);
        net.start(B, &[(A, x(10))], 2);
        net.track_all(&[A, B], 0, Entry::X(1), &[(A, 10), (B, 20)], &[]);
        net.linked(A, B, &x(10), &x(20)).await;

        // B learns set 1 and dials (b0, a1). A refuses each dial before the Syn.
        let (since, start) = (net.mark(), context.current());
        net.track(B, 1, Entry::X(1), &[(A, 11), (B, 20)], &[]);
        context.sleep(Duration::from_secs(3)).await;
        let dialed = net.dialed(since, B, A);
        assert!(!dialed.is_empty());
        assert!(
            dialed.iter().all(|dial| *dial == (Some(x(20)), x(11))),
            "{dialed:?}"
        );
        let refused = net.refused(since, A, B);
        assert_eq!(refused.len(), dialed.len());
        assert!(refused.iter().all(|error| before_syn(error)), "{refused:?}");
        assert_eq!(net.dials(since, A, B), 0, "A has nothing to dial");
        net.never_down(since, A, B);
        net.flowing(A, B, start);

        // A learns set 1 and either end may move the link.
        net.track(A, 1, Entry::X(1), &[(A, 11), (B, 20)], &[]);
        net.linked(A, B, &x(11), &x(20)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved(since, A, B, (&x(10), &x(20)), (&x(11), &x(20)));
        let start = context.current();
        net.quiet(A, B).await;
        net.flowing(A, B, start);
    });
}

/// Node A tracks sets 0 to 2 and node B only 0 and 1. B dials (b1, a1), the pair of set 1,
/// and A admits it because it ranks ahead of the link. Once B learns set 2 the link moves to
/// (a0, b2). A never dials B (B is a secondary peer).
#[test_traced]
fn dial_under_an_older_pair_ahead_of_the_link_is_admitted() {
    run(13, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(100, &[10, 11]), labeled(101, &[20, 21, 22])],
        );
        net.start(A, &[], 3);
        net.start(B, &[(A, x(10))], 3);
        net.track_all(&[A, B], 0, Entry::X(1), &[(A, 10)], &[(B, 20)]);
        net.linked(A, B, &x(10), &x(20)).await;
        net.track(A, 1, Entry::X(1), &[(A, 11)], &[(B, 21)]);
        net.track(A, 2, Entry::X(1), &[(A, 10)], &[(B, 22)]);
        context.sleep(Duration::from_secs(2)).await;

        // B learns set 1 and dials (b1, a1). A admits the two pairs ahead of the link.
        let (since, start) = (net.mark(), context.current());
        net.track(B, 1, Entry::X(1), &[(A, 11)], &[(B, 21)]);
        net.linked(A, B, &x(11), &x(21)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved_once(since, A, B, (&x(10), &x(20)), (&x(11), &x(21)));
        assert_eq!(net.ups(since, B, A), [(x(21), x(11), true)]);
        let ahead = vec![(x(22), Some(x(10))), (x(21), Some(x(11)))];
        assert_eq!(net.admitted(since, A, B)[0], ahead);

        // B learns set 2 and moves the link to (a0, b2).
        let since = net.mark();
        net.track(B, 2, Entry::X(1), &[(A, 10)], &[(B, 22)]);
        net.linked(A, B, &x(10), &x(22)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved_once(since, A, B, (&x(11), &x(21)), (&x(10), &x(22)));
        net.flowing(A, B, start);

        // Each end verifies the other's greeting under its new key, and every record verifies.
        assert!(net.verified(0, B, A, &x(11)).is_some());
        assert!(net.verified(0, A, B, &x(21)).is_some());
        assert!(net.verified(0, A, B, &x(22)).is_some());
        net.all_records_verify();
        net.quiet(A, B).await;
        assert_eq!(net.dials(0, A, B), 0, "A must not dial B");
    });
}

/// Set 1 gives node A a key it does not hold. Only the handshakes under that key fail: links
/// fall back to set 0 and stay. A signs no record under the key it does not hold, and its peers
/// verify its record under the key it holds.
#[test_traced]
fn unheld_key_fails_only_the_handshakes_that_need_it() {
    run(14, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![
                labeled(100, &[10]),
                labeled(101, &[20]),
                labeled(102, &[30]),
            ],
        );
        net.start(A, &[], 2);
        net.start(B, &[(A, x(10))], 2);
        net.start(C, &[(A, x(10))], 2);
        net.track_all(
            &[A, B, C],
            0,
            Entry::X(1),
            &[(A, 10), (B, 20), (C, 30)],
            &[],
        );
        net.track_all(
            &[A, B, C],
            1,
            Entry::X(1),
            &[(A, 11), (B, 20), (C, 30)],
            &[],
        );
        net.linked(A, B, &x(10), &x(20)).await;
        net.linked(A, C, &x(10), &x(30)).await;
        net.linked(B, C, &x(20), &x(30)).await;

        // The links stay and carry messages while the dials under the unheld key keep failing.
        let start = context.current();
        context.sleep(Duration::from_secs(10)).await;
        assert!(net.downs(0).is_empty(), "no connection may close");
        for (a, b) in [(A, B), (A, C), (B, C)] {
            net.flowing(a, b, start);
        }
        for (peer, seed) in [(B, 20), (C, 30)] {
            let refused = net.refused(0, A, peer);
            assert!(
                refused.iter().any(|error| error.starts_with("UnheldKey")),
                "{refused:?}"
            );
            assert!(net.dialed(0, peer, A).contains(&(Some(x(seed)), x(11))));
            assert!(
                net.failed(0, peer, A)
                    .contains(&(Some(x(seed)), Some(x(11))))
            );
            assert!(net.verified(0, peer, A, &x(10)).is_some());
            assert!(net.verified(0, peer, A, &x(11)).is_none());
        }

        // A finds it holds no key to sign its record of set 1 with, and signs the one of set 0.
        let signed = |own: Suite, held: bool| {
            net.since(0).iter().any(|event| {
                matches!(event, Event::Signed { local, own: o, held: h }
                    if *local == net.name(A) && *o == own && *h == held)
            })
        };
        assert!(signed(x(11), false));
        assert!(signed(x(10), true));
        assert!(!signed(x(11), true));
        net.all_records_verify();
    });
}

/// Two nodes that track the same two sets, with different keys, settle on the newest pair
/// and then never dial or try a replacement again.
#[test_traced]
fn settled_nodes_never_dial_again() {
    run(15, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(100, &[10, 11]), labeled(101, &[20, 21])],
        );
        net.start(A, &[], 2);
        net.start(B, &[(A, x(10))], 2);
        net.track_all(&[A, B], 0, Entry::X(1), &[(A, 10), (B, 20)], &[]);
        net.track_all(&[A, B], 1, Entry::X(1), &[(A, 11), (B, 21)], &[]);
        net.linked(A, B, &x(11), &x(21)).await;
        context.sleep(Duration::from_secs(2)).await;
        let failures = (
            net.counter(A, "replacement_failures", B),
            net.counter(B, "replacement_failures", A),
        );
        net.quiet(A, B).await;
        let after = (
            net.counter(A, "replacement_failures", B),
            net.counter(B, "replacement_failures", A),
        );
        assert_eq!(after, failures, "no replacement may be tried");
    });
}

/// With one legacy SAKE V1 suite in every set, a connected pair never dials again and a
/// listener admits nothing from its connected peer.
#[test_traced]
fn legacy_link_never_redials_and_admits_nothing_while_connected() {
    run(16, |context| async move {
        let named = |seed: u64| (key(seed).public_key(), vec![(Kem::X25519, seed)]);
        let mut net = Net::new(context.child("net"), vec![named(10), named(20)]);
        let v1 = suite(Entry::V1, 0);
        net.start(A, &[], 2);
        net.start(B, &[(A, v1.clone())], 2);
        net.track_all(&[A, B], 0, Entry::V1, &[(A, 10), (B, 20)], &[]);
        net.track_all(&[A, B], 1, Entry::V1, &[(A, 10), (B, 20)], &[]);
        net.linked(A, B, &v1, &v1).await;
        let start = context.current();
        net.quiet(A, B).await;

        // A second process of B dials A, and A's bouncer admits nothing.
        let since = net.mark();
        let dialed = net
            .probe(
                handshake(net.name(B), &[(Kem::X25519, 20)]),
                A,
                v1.clone(),
                None,
            )
            .await;
        assert!(dialed.is_err());
        assert_eq!(net.admitted(since, A, B), [vec![]]);
        assert!(net.refused(since, A, B)[0].starts_with("PeerRejected"));
        assert!(net.downs(0).is_empty(), "the link must stay");
        net.flowing(A, B, start);
    });
}

/// A SAKE V0 link is live and a newer set registers V1 for the same keys, so V1 ranks ahead.
/// Node A's bouncer admits the V1 pair alone, and a redundant V0 dial from node B is refused
/// after its Syn and before the SynAck: the dial fails waiting for the SynAck. The link stays.
#[test_traced]
fn legacy_redundant_dial_is_refused_before_the_syn_ack() {
    run(17, |context| async move {
        let named = |seed: u64| (key(seed).public_key(), vec![(Kem::X25519, seed)]);
        let mut net = Net::new(context.child("net"), vec![named(10), named(20)]);
        let (v0, v1) = (suite(Entry::V0, 0), suite(Entry::V1, 0));

        // B is a secondary peer, so A never dials it. B tracks only the V0 set and dials A.
        net.start(A, &[], 2);
        net.start(B, &[(A, v0.clone())], 2);
        net.track(A, 0, Entry::V0, &[(A, 10)], &[(B, 20)]);
        net.track(A, 1, Entry::V1, &[(A, 10)], &[(B, 20)]);
        net.track(B, 0, Entry::V0, &[(A, 10)], &[(B, 20)]);
        net.linked(A, B, &v0, &v0).await;
        let start = context.current();
        context.sleep(Duration::from_secs(2)).await;

        // A second process of B dials A under V0. A admits the V1 pair alone and refuses the
        // Syn, so the dialer never receives a SynAck.
        let since = net.mark();
        let dialed = net
            .probe(
                handshake(net.name(B), &[(Kem::X25519, 20)]),
                A,
                v0.clone(),
                None,
            )
            .await;
        let error = dialed.expect_err("the V0 dial must fail");
        assert!(error.starts_with("Frame(RecvFailed"), "{error}");
        assert_eq!(net.admitted(since, A, B), [vec![(v1.clone(), Some(v1))]]);
        let refused = net.refused(since, A, B);
        assert!(refused[0].starts_with("HandshakeError"), "{refused:?}");
        assert!(net.downs(0).is_empty(), "the link must stay");
        context.sleep(Duration::from_secs(2)).await;
        net.flowing(A, B, start);
    });
}

/// Two tracked sets. A link runs under (a0, b0) and node A moves on to sets 1 and 2, which
/// give it a1, so a0 leaves its tracked sets. Node B is behind. A keeps trying (a1, b0), the link
/// stays, and it moves once B learns set 1.
#[test_traced]
fn link_stays_after_its_own_key_leaves_the_tracked_sets() {
    run(18, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(100, &[10, 11]), labeled(101, &[20])],
        );
        net.start(A, &[], 2);
        net.start(B, &[(A, x(10))], 2);
        net.track_all(&[A, B], 0, Entry::X(1), &[(A, 10), (B, 20)], &[]);
        net.linked(A, B, &x(10), &x(20)).await;
        let (since, start) = (net.mark(), context.current());
        net.track(A, 1, Entry::X(1), &[(A, 11), (B, 20)], &[]);
        net.track(A, 2, Entry::X(1), &[(A, 11), (B, 20)], &[]);
        context.sleep(Duration::from_secs(5)).await;
        let dialed = net.dialed(since, A, B);
        assert!(dialed.len() >= 2, "A must keep trying");
        assert!(
            dialed.iter().all(|dial| *dial == (Some(x(11)), x(20))),
            "{dialed:?}"
        );
        assert!(net.counter(A, "replacement_failures", B) >= 2);
        net.never_down(since, A, B);
        net.flowing(A, B, start);

        // B learns set 1 and either end may move the link.
        net.track(B, 1, Entry::X(1), &[(A, 11), (B, 20)], &[]);
        net.linked(A, B, &x(11), &x(20)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved(since, A, B, (&x(10), &x(20)), (&x(11), &x(20)));
        let start = context.current();
        net.quiet(A, B).await;
        net.flowing(A, B, start);
    });
}

/// Index of the bootstrapper in the bootstrapper tests. No set names it.
const BOOT: usize = 0;

/// A bootstrapper that no set names holds k0 and k1. Validator V reaches it under k0. A set
/// gives V a new key, V's replacement dial (v1 to k0) is admitted, and the link moves. The
/// bootstrapper never dials V on account of its own key.
#[test_traced]
fn bootstrapper_admits_a_replacement_for_the_validators_new_key() {
    run(19, |context| async move {
        let v = 1;
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(110, &[90, 91]), labeled(111, &[10, 11])],
        );
        net.start(BOOT, &[], 2);
        net.start(v, &[(BOOT, x(90))], 2);
        net.track_all(&[BOOT, v], 0, Entry::X(1), &[(v, 10)], &[]);
        net.linked(v, BOOT, &x(10), &x(90)).await;
        context.sleep(Duration::from_secs(2)).await;
        assert_eq!(net.dials(0, BOOT, v), 0, "the bootstrapper must not dial V");

        // Set 1 gives V its key 11. V's replacement dial reaches the same bootstrapper key.
        let since = net.mark();
        net.track_all(&[BOOT, v], 1, Entry::X(1), &[(v, 11)], &[]);
        net.linked(v, BOOT, &x(11), &x(90)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved(since, v, BOOT, (&x(10), &x(90)), (&x(11), &x(90)));
        assert!(
            net.ups(since, v, BOOT)
                .iter()
                .all(|up| *up == (x(11), x(90), true))
        );

        // The bootstrapper dials V, if at all, only for V's new key, and never once settled.
        let dialed = net.dialed(0, BOOT, v);
        assert!(dialed.iter().all(|(_, peer)| *peer == x(11)), "{dialed:?}");
        net.all_records_verify();
        let start = context.current();
        net.quiet(v, BOOT).await;
        net.flowing(v, BOOT, start);
    });
}

/// A bootstrapper that no set names admits a validator that is one set behind. Sets 0, 1 and 2
/// give V the keys v0, v1 and v2, and the link runs under v0. The bootstrapper tracks all three
/// sets and V only sets 0 and 1, so V dials its replacement under v1. The bootstrapper admits
/// it, because v1 is ahead of v0, and the link moves. The bootstrapper dials V only under v2,
/// which V refuses until it learns set 2. Then the link moves to v2.
#[test_traced]
fn bootstrapper_admits_a_validator_that_is_one_set_behind() {
    run(31, |context| async move {
        let v = 1;
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(110, &[90]), labeled(111, &[10, 11, 12])],
        );
        net.start(BOOT, &[], 3);
        net.start(v, &[(BOOT, x(90))], 3);
        net.track_all(&[BOOT, v], 0, Entry::X(1), &[(v, 10)], &[]);
        net.linked(v, BOOT, &x(10), &x(90)).await;

        // The bootstrapper learns sets 1 and 2. V learns set 1 only and dials under v1.
        let since = net.mark();
        net.track(BOOT, 1, Entry::X(1), &[(v, 11)], &[]);
        net.track(BOOT, 2, Entry::X(1), &[(v, 12)], &[]);
        net.track(v, 1, Entry::X(1), &[(v, 11)], &[]);
        net.linked(v, BOOT, &x(11), &x(90)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved(since, v, BOOT, (&x(10), &x(90)), (&x(11), &x(90)));
        assert!(
            net.ups(since, v, BOOT)
                .iter()
                .all(|up| *up == (x(11), x(90), true))
        );

        // The bootstrapper dials V only for the newest key, which V has not learned. Those
        // dials never cost the link.
        let dialed = net.dialed(since, BOOT, v);
        assert!(dialed.iter().all(|(_, peer)| *peer == x(12)), "{dialed:?}");
        let start = context.current();
        context.sleep(Duration::from_secs(2)).await;
        net.flowing(v, BOOT, start);
        assert_eq!(net.links(v, BOOT), [(x(11), x(90))]);

        // V learns set 2 and the link moves to its newest key.
        let since = net.mark();
        net.track(v, 2, Entry::X(1), &[(v, 12)], &[]);
        net.linked(v, BOOT, &x(12), &x(90)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved(since, v, BOOT, (&x(11), &x(90)), (&x(12), &x(90)));
        net.all_records_verify();
        let start = context.current();
        net.quiet(v, BOOT).await;
        net.flowing(v, BOOT, start);
    });
}

/// A set names a bootstrapper under another key than the one its dialer was configured with.
/// Validator V holds a link under the configured suite k0. Set 1 names the bootstrapper under
/// k1. The link under k0 carries traffic until V's link under k1 is up, and then closes: the
/// link moves once and V is never without a connection. V is secondary in every set, so only V
/// dials.
#[test_traced]
fn bootstrapper_link_moves_without_a_gap_when_a_set_names_another_key() {
    run(33, |context| async move {
        let v = 1;
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(110, &[90, 91]), labeled(111, &[10])],
        );
        net.start(BOOT, &[], 2);
        net.start(v, &[(BOOT, x(90))], 2);
        net.track_all(&[BOOT, v], 0, Entry::X(1), &[], &[(v, 10)]);
        net.linked(v, BOOT, &x(10), &x(90)).await;
        context.sleep(Duration::from_secs(2)).await;

        // Set 1 names the bootstrapper under k1. V replaces its link, which never goes down.
        let (since, start) = (net.mark(), context.current());
        net.track_all(&[BOOT, v], 1, Entry::X(1), &[(BOOT, 91)], &[(v, 10)]);
        net.linked(v, BOOT, &x(10), &x(91)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved_once(since, v, BOOT, (&x(10), &x(90)), (&x(10), &x(91)));
        net.flowing(v, BOOT, start);
        assert_eq!(net.dials(0, BOOT, v), 0, "the bootstrapper must not dial V");

        // The replaced suite is not dialed again.
        let dialed = net.dialed(since, v, BOOT);
        assert!(dialed.iter().all(|(_, peer)| *peer == x(91)), "{dialed:?}");
        net.all_records_verify();
        let start = context.current();
        net.quiet(v, BOOT).await;
        net.flowing(v, BOOT, start);
    });
}

/// A key that a peer has left stops deciding where the peer is dialed once its suite is evicted.
/// Node P holds k0 and k1 and starts first. A second node runs under P's name with k0 alone, at
/// another address, as whoever else holds P's old key does. It starts later, so its record
/// carries the later timestamp, and while set 0 is tracked the hub and node A dial P's name
/// there. Sets 1 and 2 give P the key k1 and evict set 0. A then dials P at its own address and
/// links under k1. A is secondary in every set, so no node dials it and only A dials P.
///
/// ```text
///   tracked sets     records A holds for P                  A dials P at
///   0                k0: the other address, later           the other address
///   0, 1             k0: as above   k1: P's address         the other address, the newest
///   1, 2             k1: P's address                        P's address
/// ```
#[test_traced]
fn peer_is_dialed_at_its_own_address_once_its_old_key_is_evicted() {
    run(35, |context| async move {
        let (hub, a, p, other) = (0, 1, 2, 3);
        let mut net = Net::new(
            context.child("net"),
            vec![
                labeled(120, &[30]),
                labeled(121, &[20]),
                labeled(122, &[10, 11]),
                labeled(122, &[10]),
            ],
        );
        let primary = |seed: u64| [(hub, 30), (p, seed)];
        let secondary = [(a, 20)];

        // P starts first and tracks no set yet, so no node links with it. The other holder of
        // k0 starts later under the same name.
        net.start(hub, &[], 2);
        net.start(a, &[(hub, x(30))], 2);
        net.start(p, &[(hub, x(30))], 2);
        context.sleep(Duration::from_secs(1)).await;
        net.start(other, &[(hub, x(30))], 2);

        // Set 0 gives P's name the key k0. The hub and A link with the holder of k0 and keep
        // its record.
        net.track_all(&[hub, a, other], 0, Entry::X(1), &primary(10), &secondary);
        net.linked(hub, p, &x(30), &x(10)).await;
        net.linked(a, p, &x(20), &x(10)).await;

        // Set 1 gives P the key k1. P links with the hub under it, and A learns P's record
        // under k1 from the hub. A still dials the address of the newer record, where no node
        // holds k1, so its link stays under k0.
        let since = net.mark();
        net.track(p, 0, Entry::X(1), &primary(10), &secondary);
        net.track_all(&[hub, a, p], 1, Entry::X(1), &primary(11), &secondary);
        net.linked(hub, p, &x(30), &x(11)).await;
        net.wait("A must verify the record of P under k1", || {
            net.verified(since, a, p, &x(11)).is_some()
        })
        .await;
        context.sleep(Duration::from_secs(2)).await;
        assert_eq!(net.links(a, p), [(x(20), x(10))]);

        // Set 2 evicts set 0, and k0 with it. A dials P at its own address and links under k1.
        net.track_all(&[hub, a, p], 2, Entry::X(1), &primary(11), &secondary);
        net.linked(a, p, &x(20), &x(11)).await;
        let start = context.current();
        context.sleep(Duration::from_secs(2)).await;
        net.flowing(a, p, start);
        assert_eq!(net.links(a, p), [(x(20), x(11))]);
        net.all_records_verify();
    });
}

/// A node that tracks only an older set finds a peer that restarted at a new address, through a
/// relay that holds the peer's old record under the old key. P restarts at Y with both of its
/// keys. The relay links with P under k1 and learns Y from its greeting, under k1 alone. It
/// then asks P for its record under k0, which only P can sign, and shares it with R. R tracks
/// only set 0 and is secondary in every set, so no node dials it.
///
/// ```text
///   set 0: P k0, R secondary             set 1: relay, P k1, R secondary
///
///   relay holds for P    k0: X    k1: Y  after the restart
///   relay to P           bit vector of set 0 with the bit of P clear
///   P to relay           its record for set 0: Y, signed with k0
///   R asks the relay     for set 0 and gets Y, dials P there and links under k0
/// ```
#[test_traced]
fn lagging_node_finds_a_restarted_peer_through_a_relay() {
    run(37, |context| async move {
        let (relay, p, r) = (0, 1, 2);
        let mut net = Net::new(
            context.child("net"),
            vec![
                labeled(140, &[30]),
                labeled(141, &[10, 11]),
                labeled(142, &[20]),
            ],
        );
        let older = |net: &mut Net, nodes: &[usize]| {
            net.track_all(nodes, 0, Entry::X(1), &[(p, 10)], &[(r, 20)]);
        };
        let newer = |net: &mut Net, nodes: &[usize]| {
            net.track_all(nodes, 1, Entry::X(1), &[(relay, 30), (p, 11)], &[(r, 20)]);
        };

        // Every node tracks set 0 and links with the others. Set 0 does not name the relay,
        // which P and R reach as their bootstrapper.
        net.start(relay, &[], 2);
        net.start(p, &[(relay, x(30))], 2);
        net.start(r, &[(relay, x(30))], 2);
        older(&mut net, &[relay, p, r]);
        net.linked(p, relay, &x(10), &x(30)).await;
        net.linked(r, relay, &x(20), &x(30)).await;
        net.linked(r, p, &x(20), &x(10)).await;

        // The relay tracks set 1. P restarts at a new address and tracks both sets. It links
        // with the relay under k1, the only pair the two share.
        let since = net.mark();
        newer(&mut net, &[relay]);
        net.restart(p, &[(relay, x(30))], 2);
        older(&mut net, &[p]);
        newer(&mut net, &[p]);
        net.linked(p, relay, &x(11), &x(30)).await;
        assert!(
            net.ups(since, relay, p)
                .iter()
                .all(|(own, suite, _)| (own, suite) == (&x(30), &x(11)))
        );

        // R, which tracks set 0 alone, links with P at its new address under k0. P never
        // dialed R.
        net.linked(r, p, &x(20), &x(10)).await;
        let start = context.current();
        context.sleep(Duration::from_secs(2)).await;
        net.flowing(r, p, start);
        assert_eq!(net.dials(since, p, r), 0, "P must not dial R");
        net.all_records_verify();
    });
}

/// A bootstrapper that no set names holds k0 and k1, k1 added last. It answers one validator
/// under k0 and another under k1. Both links stay, and the bootstrapper never dials either
/// validator.
#[test_traced]
fn bootstrapper_answers_under_each_key_it_holds_and_never_redials() {
    run(20, |context| async move {
        let (v, w) = (1, 2);
        let mut net = Net::new(
            context.child("net"),
            vec![
                labeled(110, &[90, 91]),
                labeled(111, &[10]),
                labeled(112, &[20]),
            ],
        );
        net.start(BOOT, &[], 2);
        net.start(v, &[(BOOT, x(90))], 2);
        net.start(w, &[(BOOT, x(91))], 2);
        net.track_all(&[BOOT, v, w], 0, Entry::X(1), &[(v, 10), (w, 20)], &[]);
        net.linked(v, BOOT, &x(10), &x(90)).await;
        net.linked(w, BOOT, &x(20), &x(91)).await;
        net.linked(v, w, &x(10), &x(20)).await;
        let (since, start) = (net.mark(), context.current());
        net.quiet(v, BOOT).await;
        assert_eq!(net.dials(since, BOOT, w) + net.dials(since, w, BOOT), 0);
        for peer in [v, w] {
            assert_eq!(
                net.dials(0, BOOT, peer),
                0,
                "the bootstrapper must not dial"
            );
            assert_eq!(net.counter(BOOT, "replacement_failures", peer), 0);
            net.flowing(peer, BOOT, start);
        }
        assert!(net.downs(0).is_empty(), "no connection may close");
    });
}

/// A live pair that is no longer a candidate ranks last. Set 11 names only A, under a1, and
/// the link runs under (a1, b0). Set 12 names only B, under b1. The candidates become (a1, b1)
/// and (a0, b0), and the link moves to (a1, b1).
#[test_traced]
fn live_pair_that_left_the_candidates_is_replaced() {
    run(21, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(100, &[10, 11]), labeled(101, &[20, 21])],
        );
        net.start(A, &[], 3);
        net.start(B, &[(A, x(10))], 3);
        net.track_all(&[A, B], 10, Entry::X(1), &[(A, 10), (B, 20)], &[]);
        net.linked(A, B, &x(10), &x(20)).await;
        net.track_all(&[A, B], 11, Entry::X(1), &[(A, 11)], &[]);
        net.linked(A, B, &x(11), &x(20)).await;
        let since = net.mark();
        net.track_all(&[A, B], 12, Entry::X(1), &[(B, 21)], &[]);
        net.linked(A, B, &x(11), &x(21)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved(since, A, B, (&x(11), &x(20)), (&x(11), &x(21)));
        let start = context.current();
        net.quiet(A, B).await;
        net.flowing(A, B, start);
    });
}

/// Validator V starts tracking sets 0 and 1, and its key changed in set 1. The bootstrapper,
/// which no set names, tracks only set 0. V's first dial, under its new key, is refused before
/// the Syn, and its second, under its older key, connects.
#[test_traced]
fn validator_reaches_a_bootstrapper_that_is_behind_under_its_older_key() {
    run(22, |context| async move {
        let v = 1;
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(110, &[90]), labeled(111, &[10, 11])],
        );
        net.start(BOOT, &[], 2);
        net.track(BOOT, 0, Entry::X(1), &[(v, 10)], &[]);
        net.start(v, &[(BOOT, x(90))], 2);
        net.track(v, 0, Entry::X(1), &[(v, 10)], &[]);
        net.track(v, 1, Entry::X(1), &[(v, 11)], &[]);
        net.linked(v, BOOT, &x(10), &x(90)).await;
        let dialed = net.dialed(0, v, BOOT);
        assert_eq!(dialed[..2], [(Some(x(11)), x(90)), (Some(x(10)), x(90))]);
        let refused = net.refused(0, BOOT, v);
        assert!(refused[0].starts_with("UnacceptedKey"), "{refused:?}");
        assert_eq!(net.ups(0, v, BOOT), [(x(10), x(90), true)]);
    });
}

/// The newest sets of two nodes use different entries. Set 10 names A and B under entry 7,
/// and set 11 names only A, under entry 8. The preferred pairs of the two ends differ. They link
/// under the pair of set 10, and the link stays while B keeps trying its preferred pair, which A
/// refuses before the Syn.
#[test_traced]
fn nodes_whose_newest_entries_differ_meet_at_the_shared_pair() {
    run(23, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![both(100, &[10]), both(101, &[20])],
        );
        let (seven, eight) = (Entry::X(7), Entry::M(8));
        net.start(A, &[], 2);
        net.start(B, &[(A, suite(seven, 10))], 2);
        net.track_all(&[A, B], 10, seven, &[(A, 10), (B, 20)], &[]);
        net.track_all(&[A, B], 11, eight, &[(A, 10)], &[]);
        net.linked(A, B, &suite(seven, 10), &suite(seven, 20)).await;
        let (since, start) = (net.mark(), context.current());
        context.sleep(LONG).await;
        assert!(net.downs(0).is_empty(), "no connection may close");
        assert!(net.ups(since, A, B).is_empty(), "no connection may open");
        net.flowing(A, B, start);

        // B keeps trying A under entry 8, and A refuses each try before the Syn.
        let refused = net.refused(since, A, B);
        assert!(!refused.is_empty() && refused.iter().all(|error| before_syn(error)));
        assert!(
            net.dialed(since, B, A)
                .iter()
                .all(|(_, peer)| *peer == suite(eight, 10))
        );
    });
}

/// A third party sends claims with node B's name to node A's listener during each of A's
/// dials of B. A is ahead and B never dials A (A is a secondary peer), so only A's fallback
/// reaches B. A claim changes nothing at A: B refuses A's first dial, under the newest pair,
/// before the Syn, and A's second dial, under the older pair, connects.
#[test_traced]
fn spoofed_claims_do_not_stop_the_fallback() {
    run(24, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(100, &[10, 11]), labeled(101, &[20, 21])],
        );

        // B tracks the old set alone. A starts with both sets, bootstraps from B, and holds its
        // first dial for half a second, during which the third party claims B's name.
        net.start(B, &[], 2);
        net.track(B, 0, Entry::X(1), &[(B, 20)], &[(A, 10)]);
        let gate = net.hold(A, B);
        net.start(A, &[(B, x(20))], 2);
        let _spoofer = net.spoof(A, B, x(10));
        net.track(A, 0, Entry::X(1), &[(B, 20)], &[(A, 10)]);
        net.track(A, 1, Entry::X(1), &[(B, 21)], &[(A, 11)]);
        net.wait("A must dial B", || net.dials(0, A, B) > 0).await;
        context.sleep(Duration::from_millis(500)).await;
        gate.store(true, Ordering::Release);
        net.linked(A, B, &x(10), &x(20)).await;

        // A's second dial ran under the older pair and connected.
        let dialed = net.dialed(0, A, B);
        assert_eq!(dialed[..2], [(Some(x(11)), x(21)), (Some(x(10)), x(20))]);
        let refused = net.refused(0, B, A);
        assert!(refused[0].starts_with("UnacceptedKey"), "{refused:?}");
        assert_eq!(net.ups(0, A, B), [(x(10), x(20), true)]);
        assert_eq!(net.dials(0, B, A), 0, "B must not dial A");

        // A's bouncer was asked about B while A's first dial was reserved, before that dial
        // failed.
        let log = net.since(0);
        let first = log
            .iter()
            .position(|event| {
                matches!(event, Event::Dial { local, peer, .. }
                    if *local == net.name(A) && *peer == net.name(B))
            })
            .expect("A must dial B");
        let failed = first
            + log[first..]
                .iter()
                .position(|event| {
                    matches!(event, Event::Fail { local, role: Role::Dialer, peer: Some(peer), .. }
                        if *local == net.name(A) && *peer == net.name(B))
                })
                .expect("A's first dial must fail");
        assert!(
            log[first..failed].iter().any(|event| {
                matches!(event, Event::Answer { local, peer, .. }
                    if *local == net.name(A) && *peer == net.name(B))
            }),
            "a claim must arrive while A's first dial is reserved"
        );
    });
}

/// A replacement is judged once at each end. Sets 0 and 1 give the link of nodes A and B
/// the pairs (a0, b0) and (a1, b1), and only A dials (A is a secondary peer). The link runs
/// under (a0, b0). Once both track set 1, A dials (a1, b1), and while that dial is reserved A
/// registers set 2, which gives (a0, b0) again, with set 1 still tracked. Both ends install
/// (a1, b1) and the link never goes down. Once B learns set 2 too, one more replacement returns
/// the link to (a0, b0). If set 1 is evicted meanwhile instead, A no longer accepts B under b1
/// and refuses the replacement, and the pair ends linked under (a0, b0).
#[rstest]
#[case::installs_a_replacement_a_later_set_ranks_behind(false, 25)]
#[case::refuses_a_replacement_whose_peer_suite_was_evicted(true, 26)]
#[test_traced]
fn dialer_judges_a_replacement_once(#[case] evicted: bool, #[case] seed: u64) {
    run(seed, move |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(100, &[10, 11]), labeled(101, &[20, 21])],
        );
        let tracked = if evicted { 2 } else { 3 };
        let old = |set: u64, net: &mut Net, node: usize| {
            net.track(node, set, Entry::X(1), &[(B, 20)], &[(A, 10)]);
        };
        net.start(B, &[], 3);
        net.start(A, &[(B, x(20))], tracked);
        old(0, &mut net, B);
        old(0, &mut net, A);
        net.linked(A, B, &x(10), &x(20)).await;

        // B learns set 1 first, so it admits A's replacement dial under (a1, b1). A holds that dial
        // for a second and registers set 2 meanwhile, and set 3 too if set 1 is to be evicted.
        net.track(B, 1, Entry::X(1), &[(B, 21)], &[(A, 11)]);
        context.sleep(Duration::from_secs(1)).await;
        let (since, start) = (net.mark(), context.current());
        let gate = net.hold(A, B);
        net.track(A, 1, Entry::X(1), &[(B, 21)], &[(A, 11)]);
        net.wait("A must dial (a1, b1)", || {
            net.dialed(since, A, B).contains(&(Some(x(11)), x(21)))
        })
        .await;
        old(2, &mut net, A);
        if evicted {
            old(3, &mut net, A);
        }
        let registered = net.mark();
        context.sleep(Duration::from_secs(1)).await;
        gate.store(true, Ordering::Release);
        let held = |net: &Net| net.ups(registered, A, B).contains(&(x(11), x(21), true));

        // Without set 1, A refuses the replacement, which closes. The pair ends linked under
        // (a0, b0).
        if evicted {
            net.wait("A must close (a1, b1)", || {
                net.downs(since)
                    .iter()
                    .any(|down| *down == (net.name(A), net.name(B), x(11), x(21)))
            })
            .await;
            assert!(
                held(&net),
                "the handshake must end after A registered set 3"
            );
            net.linked(A, B, &x(10), &x(20)).await;
            return;
        }

        // Both ends install (a1, b1), and the link never goes down.
        net.linked(A, B, &x(11), &x(21)).await;
        assert!(
            held(&net),
            "the handshake must end after A registered set 2"
        );
        context.sleep(Duration::from_secs(2)).await;
        net.moved_once(since, A, B, (&x(10), &x(20)), (&x(11), &x(21)));
        net.flowing(A, B, start);

        // A prefers (a0, b0) now and B refuses it until B learns set 2. Then the link moves to
        // (a0, b0) once, and nobody dials again.
        let since = net.mark();
        context.sleep(Duration::from_secs(2)).await;
        assert!(net.dialed(since, A, B).contains(&(Some(x(10)), x(20))));
        net.never_down(since, A, B);
        old(2, &mut net, B);
        net.linked(A, B, &x(10), &x(20)).await;
        context.sleep(Duration::from_secs(2)).await;
        net.moved_once(since, A, B, (&x(11), &x(21)), (&x(10), &x(20)));
        net.all_records_verify();
        net.quiet(A, B).await;
        assert_eq!(net.dials(0, B, A), 0, "B must not dial A");
    });
}

/// The newest sets of two nodes that both dial use different entries on both sides. Set 10
/// names A and B under entry 7, set 11 names only A, under entry 8, and set 12 names only B,
/// under entry 9. They link under the pair of set 10, and the link stays for a long time while
/// each end keeps trying its preferred pair, which the other refuses before the Syn.
#[test_traced]
fn crossed_dials_meet_at_the_shared_pair_when_newest_entries_differ_on_both_sides() {
    run(27, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![both(100, &[10]), both(101, &[20])],
        );
        let (seven, eight, nine) = (Entry::X(7), Entry::M(8), Entry::X(9));
        net.start(A, &[(B, suite(seven, 20))], 3);
        net.start(B, &[(A, suite(seven, 10))], 3);
        for node in [A, B] {
            net.track(node, 10, seven, &[(A, 10), (B, 20)], &[]);
            net.track(node, 11, eight, &[(A, 10)], &[]);
            net.track(node, 12, nine, &[(B, 20)], &[]);
        }
        net.linked(A, B, &suite(seven, 10), &suite(seven, 20)).await;

        // The link stays while each end keeps trying its preferred pair, refused before the Syn.
        let (since, start) = (net.mark(), context.current());
        context.sleep(LONG).await;
        assert!(net.downs(since).is_empty(), "no connection may close");
        assert!(net.ups(since, A, B).is_empty(), "no connection may open");
        net.flowing(A, B, start);
        for (local, peer, preferred) in [(A, B, suite(nine, 20)), (B, A, suite(eight, 10))] {
            let dialed = net.dialed(since, local, peer);
            assert!(!dialed.is_empty(), "node {local} must keep trying");
            assert!(
                dialed.iter().all(|(_, suite)| *suite == preferred),
                "{dialed:?}"
            );
            let refused = net.refused(since, peer, local);
            assert!(refused.iter().all(|error| before_syn(error)), "{refused:?}");
        }
    });
}

/// Two nodes that both dial start with no link and three sets that give them three pairs.
/// Their first dials may cross and fail, and each failed dial moves on to the next pair, so they
/// may first connect under an older pair. Whatever the order of their dials, they end with one
/// link under the newest pair and stop dialing.
#[rstest]
#[test_traced]
fn crossing_dials_converge_on_the_preferred_pair(
    #[values(0, 1, 2, 3, 4, 5, 6, 7, 8, 9)] seed: u64,
) {
    run(seed, |context| async move {
        let mut net = Net::new(
            context.child("net"),
            vec![labeled(100, &[10, 11, 12]), labeled(101, &[20, 21, 22])],
        );
        net.start(A, &[(B, x(20))], 3);
        net.start(B, &[(A, x(10))], 3);
        for (set, (a, b)) in [(10, 20), (11, 21), (12, 22)].into_iter().enumerate() {
            let set = u64::try_from(set).unwrap();
            net.track_all(&[A, B], set, Entry::X(1), &[(A, a), (B, b)], &[]);
        }
        net.linked(A, B, &x(12), &x(22)).await;
        net.all_records_verify();
        net.quiet(A, B).await;
    });
}
