//! Checks that nodes of a `lookup` network that hold several keys move their links between key pairs
//! without ever losing them, whichever node learns a new peer set first.
//!
//! Every node holds three Ed25519 keys from its start. A peer set gives each member one of them
//! under one entry: a named SAKE V2 suite with a scheme byte, or a legacy keyed suite. Two sets of
//! one entry may give a node different keys, and a later set may use another entry:
//!
//! ```text
//!   set   entry          A    B        link
//!   0     named, byte 1  a0   b0       (a0, b0)
//!   1     named, byte 1  a0   b1       (a0, b1) replaces (a0, b0) once both track set 1
//!   2     named, byte 2  a0   b1       (a0, b1) of byte 2 replaces it again
//! ```
//!
//! Each test isolates which node dials by naming the other node only as secondary in its sets
//! (a node never dials a secondary peer). It reads the shared log of every node's upgrader: each
//! dial with the pair it ran under, each bouncer answer, each connection opened or closed with
//! the pair of its end, and each failure with its error.

#[path = "common/logged.rs"]
mod logged;

use commonware_cryptography::{ChaCha20Poly1305, Signer as _, ed25519};
use commonware_macros::test_traced;
use commonware_p2p::{
    Address, AddressableManager as _, Ingress, Receiver as _, Recipients, Sender as _,
    TrackedPeers,
    authenticated::lookup::{Config, Network, Oracle},
};
use commonware_runtime::{
    Clock as _, Handle, Listener as _, Metrics as _, Network as _, Quota, Runner as _,
    Spawner as _, Supervisor as _, deterministic,
};
use commonware_stream::{
    Admission, Entry as _, SakeCups, SakeCupsSuite, Upgrader as _,
    cups::{self, Cups},
    sake::{self, Sake},
};
use commonware_utils::{
    NZDuration, NZU32, NZUsize, NonZeroDuration, ordered::Map, sequence::FixedBytes, sync::Mutex,
};
use logged::{Event, Gates, Journal, Link, Logged, Role, Session};
use rstest::rstest;
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};

const NAMESPACE: &[u8] = b"lookup_keys";
const MAX_MESSAGE_SIZE: u32 = 1_024;
const SYNCHRONY_BOUND: Duration = Duration::from_secs(5);
const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(10);

/// Minimum time between two reservations of one peer.
const COOLDOWN: Duration = Duration::from_millis(250);

/// Time a quiet check waits: many cooldowns.
const QUIET: Duration = Duration::from_secs(10);

/// Number of keys every node holds unless a test says otherwise.
const KEYS: usize = 3;

/// Name of a node: the encoding of its key 0, so that legacy keyed suites can name it too.
type Name = FixedBytes<32>;

/// Handshake every node runs.
type Handshake = SakeCups<Name, ChaCha20Poly1305>;

/// Suite a peer set registers for one node.
type Suite = SakeCupsSuite;

/// Returns key `index` of node `node`.
fn key(node: usize, index: usize) -> ed25519::PrivateKey {
    ed25519::PrivateKey::from_seed((1_000 * (node + 1) + index) as u64)
}

/// Returns the name of node `node`.
fn name(node: usize) -> Name {
    let key = key(node, 0).public_key();
    Name::new(key.as_ref().try_into().expect("key must be 32 bytes"))
}

/// Returns the node named `name`.
fn node(name: &Name) -> usize {
    (0..64)
        .find(|n| self::name(*n) == *name)
        .expect("name of a node")
}

/// Returns the address node `node` listens on.
const fn socket(node: usize) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9_000 + node as u16)
}

/// Entry a peer set registers its members under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Named SAKE V2 suites with this scheme byte, each with the member's key.
    Named(u8),
    /// Keyed legacy suites at SAKE V0 and CUPS V0. They name each member by its key 0.
    V0,
    /// Keyed legacy suites at SAKE V1 and CUPS V1.
    V1,
}

impl Kind {
    /// Returns the suite this entry gives node `node` with its key `index`.
    fn suite(self, node: usize, index: usize) -> Suite {
        match self {
            Self::Named(scheme) => SakeCupsSuite::named(
                key(node, index).public_key(),
                sake::X25519,
                scheme,
                cups::Version::V1,
            ),
            Self::V0 => SakeCupsSuite::keyed::<ed25519::PublicKey, _>(
                sake::X25519,
                sake::Legacy::V0,
                cups::Version::V0,
            ),
            Self::V1 => SakeCupsSuite::keyed::<ed25519::PublicKey, _>(
                sake::X25519,
                sake::Legacy::V1,
                cups::Version::V1,
            ),
        }
    }
}

/// A peer set: its index, its entry, and each member with the index of the key it gives it.
#[derive(Clone, Debug)]
struct Set {
    index: u64,
    kind: Kind,
    members: Vec<(usize, usize)>,
}

/// Returns peer set `index` of entry `kind` with `members`.
fn set(index: u64, kind: Kind, members: &[(usize, usize)]) -> Set {
    Set {
        index,
        kind,
        members: members.to_vec(),
    }
}

/// The two ends of a link under one entry, each a node with the index of its key.
#[derive(Clone, Copy, Debug)]
struct Pair {
    kind: Kind,
    ends: [(usize, usize); 2],
}

/// Returns the pair of node `a` with key `ka` and node `b` with key `kb` under `kind`.
const fn pair(kind: Kind, (a, ka): (usize, usize), (b, kb): (usize, usize)) -> Pair {
    Pair {
        kind,
        ends: [(a, ka), (b, kb)],
    }
}

impl Pair {
    /// Returns the suite of `node`, one of the two ends.
    fn suite(&self, node: usize) -> Suite {
        let (node, index) = *self
            .ends
            .iter()
            .find(|(end, _)| *end == node)
            .expect("node must be an end of the pair");
        self.kind.suite(node, index)
    }

    /// Returns `true` if one end of a link under this pair is `link`.
    fn runs(&self, link: &Link<Name, Suite>) -> bool {
        let (local, peer) = (node(&link.local), node(&link.peer));
        self.joins(local, peer) && link.own == self.suite(local) && link.suite == self.suite(peer)
    }

    /// Returns `true` if a dial from `local` to `peer` under `suite` and `own` asked
    /// for this pair.
    fn dialed(&self, local: usize, peer: usize, suite: &Suite, own: &Option<Suite>) -> bool {
        self.joins(local, peer)
            && *suite == self.suite(peer)
            && own.as_ref() == Some(&self.suite(local))
    }

    /// Returns `true` if the two ends are `a` and `b`, in either order.
    const fn joins(&self, a: usize, b: usize) -> bool {
        let [(x, _), (y, _)] = self.ends;
        (x == a && y == b) || (x == b && y == a)
    }
}

/// Which nodes of a pair dial each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Only the first node of two dials the other: the second names it as secondary. A link
    /// then moves exactly once and is never down ([Net::moved]).
    OneWay,
    /// Both nodes dial. Two dials that cross both fail, which can drop the link until the next
    /// dial and move the next dial to an older pair ([Net::moved_crossing]).
    Both,
}

/// Running network of one node.
struct Node {
    handshake: Handshake,
    oracle: Oracle<Name, Suite>,
    _tasks: Vec<Handle<()>>,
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

/// Nodes of one test with the log their upgraders share.
struct Net {
    context: deterministic::Context,
    journal: Journal<Name, Suite>,
    /// Dials the upgraders hold before their handshake starts.
    gates: Gates<Name>,
    /// Namespace and message limit the network runs handshakes with, once a node has dialed
    /// or listened.
    session: Session,
    /// Stage that every node currently broadcasts.
    stage: Arc<AtomicU8>,
    /// Deliveries as (stage, sender, recipient).
    delivered: Arc<Mutex<HashSet<(u8, Name, Name)>>>,
    /// Pace of each node started from now on.
    pace: Pace,
    /// Address a node dials a peer at when it is not the address of the peer, as (node, peer),
    /// with the relay that listens there ([Self::relay]).
    relays: HashMap<(usize, usize), (SocketAddr, Handle<()>)>,
    /// Number of peer sets each node tracks.
    tracked: NonZeroUsize,
    /// Indices of the keys each node holds.
    held: Vec<Vec<usize>>,
    nodes: Vec<Option<Node>>,
}

impl Net {
    /// Returns `count` nodes, none started, that each track `tracked` peer sets and hold
    /// [KEYS] keys.
    fn new(context: &deterministic::Context, count: usize, tracked: usize) -> Self {
        Self {
            context: context.child("net"),
            journal: Journal::default(),
            gates: Gates::default(),
            session: Session::default(),
            stage: Arc::default(),
            delivered: Arc::default(),
            pace: Pace {
                dial_frequency: NZDuration!(Duration::from_millis(200)),
                cooldown: COOLDOWN,
                per_ip: Quota::per_second(NZU32!(128)),
            },
            relays: HashMap::new(),
            tracked: NonZeroUsize::new(tracked).unwrap(),
            held: vec![(0..KEYS).collect(); count],
            nodes: (0..count).map(|_| None).collect(),
        }
    }

    /// Starts node `index` with every key it holds. It broadcasts the current stage and records
    /// every delivery.
    fn start(&mut self, index: usize) {
        // Build the handshake with every key the node holds. The key added last is its default.
        let mut handshake = Sake::new(name(index), SYNCHRONY_BOUND, MAX_HANDSHAKE_AGE);
        for held in &self.held[index] {
            handshake = handshake.with(key(index, *held), sake::X25519);
        }
        let handshake: Handshake = Cups::new(handshake);

        // Start the network.
        let context = self.context.child("node").with_attribute("index", index);
        let upgrader = Logged {
            inner: handshake.clone(),
            journal: self.journal.clone(),
            gates: self.gates.clone(),
            session: self.session.clone(),
        };
        let mut config = Config::local(
            upgrader,
            NAMESPACE,
            socket(index),
            NZUsize!(16),
            MAX_MESSAGE_SIZE,
            NZUsize!(1_000),
        );
        config.peer_connection_cooldown = self.pace.cooldown;
        config.dial_frequency = self.pace.dial_frequency;
        config.allowed_handshake_rate_per_ip = self.pace.per_ip;
        config.allowed_handshake_rate_per_subnet = Quota::per_second(NZU32!(256));
        config.tracked_peer_sets = self.tracked;
        let (mut network, oracle) = Network::new(context.child("network"), config);
        let (mut sender, mut receiver) = network.register(0, Quota::per_second(NZU32!(100)));
        let network = network.start();

        // Broadcast the current stage until stopped.
        let stage = self.stage.clone();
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
        let delivered = self.delivered.clone();
        let recorder = context.child("recorder").spawn(move |_| async move {
            while let Ok((from, message)) = receiver.recv().await {
                delivered
                    .lock()
                    .insert((message.as_ref()[0], from, name(index)));
            }
        });
        self.nodes[index] = Some(Node {
            handshake,
            oracle,
            _tasks: vec![network, broadcaster, recorder],
        });
    }

    /// Makes node `local` dial node `peer` through a relay in every set registered from now
    /// on. The dials reach `peer` after each of `delays` in turn ([logged::relay]).
    fn relay(&mut self, local: usize, peer: usize, delays: &[Duration]) {
        let listen = socket(100 + peer);
        let relay = logged::relay(
            self.context.child("relay"),
            listen,
            socket(peer),
            delays.to_vec(),
        );
        self.relays.insert((local, peer), (listen, relay));
    }

    /// Starts every node.
    fn start_all(&mut self) {
        for index in 0..self.nodes.len() {
            self.start(index);
        }
    }

    /// Registers `set` with node `index`, which names the members in `secondary` as
    /// secondary peers and every other member as primary. A node never dials a secondary peer.
    fn register(&mut self, index: usize, set: &Set, secondary: &[usize]) {
        let node = self.nodes[index].as_mut().expect("node must be running");
        let split = |filter: bool| {
            set.members
                .iter()
                .filter(|(member, _)| secondary.contains(member) == filter)
                .copied()
                .collect::<Vec<_>>()
        };
        let (primary, other) = (split(false), split(true));
        let relays = &self.relays;
        let address = |member: usize| match relays.get(&(index, member)) {
            Some((relay, _)) => Address::Asymmetric {
                ingress: Ingress::Socket(*relay),
                egress: socket(member),
            },
            None => Address::Symmetric(socket(member)),
        };
        match set.kind {
            Kind::Named(scheme) => {
                let entry = node
                    .handshake
                    .named(sake::X25519, scheme, cups::Version::V1);
                let peers = |members: Vec<(usize, usize)>| {
                    let peers: Vec<_> = members
                        .into_iter()
                        .map(|(member, index)| {
                            (
                                name(member),
                                (address(member), key(member, index).public_key()),
                            )
                        })
                        .collect();
                    Map::try_from(peers).unwrap()
                };
                let peers = TrackedPeers::new(peers(primary), peers(other));
                let _ = node.oracle.track(set.index, entry.peers(peers));
            }
            Kind::V0 | Kind::V1 => {
                let (sake, cups) = if set.kind == Kind::V0 {
                    (sake::Legacy::V0, cups::Version::V0)
                } else {
                    (sake::Legacy::V1, cups::Version::V1)
                };
                let entry = node
                    .handshake
                    .keyed::<ed25519::PublicKey, _>(sake::X25519, sake, cups);
                let peers = |members: Vec<(usize, usize)>| {
                    let peers: Vec<_> = members
                        .into_iter()
                        .map(|(member, _)| (name(member), address(member)))
                        .collect();
                    Map::try_from(peers).unwrap()
                };
                let peers = TrackedPeers::new(peers(primary), peers(other));
                let _ = node.oracle.track(set.index, entry.peers(peers));
            }
        }
    }

    /// Registers `set` with every running node, each naming every member as primary.
    fn track(&mut self, set: &Set) {
        for index in 0..self.nodes.len() {
            if self.nodes[index].is_some() {
                self.register(index, set, &[]);
            }
        }
    }

    /// Registers `set` with every running node, each naming the nodes before it as secondary.
    /// Of two nodes, only the first dials the other.
    fn track_one_way(&mut self, set: &Set) {
        for index in 0..self.nodes.len() {
            if self.nodes[index].is_some() {
                let before: Vec<_> = (0..index).collect();
                self.register(index, set, &before);
            }
        }
    }

    /// Registers `set` with every running node, the way `mode` dials.
    fn spread(&mut self, set: &Set, mode: Mode) {
        match mode {
            Mode::OneWay => self.track_one_way(set),
            Mode::Both => self.track(set),
        }
    }

    /// Waits until the link of `old` moved to `new` and checks the move from log position
    /// `since` with [Self::moved] or, if both nodes dial, [Self::moved_crossing].
    async fn shift(&self, since: usize, old: &Pair, new: &Pair, mode: Mode) {
        match mode {
            Mode::OneWay => self.moved(since, old, new).await,
            Mode::Both => self.moved_crossing(since, old, new).await,
        }
    }

    /// Holds the next dial of `local` to `peer` before its handshake starts, until the returned
    /// gate is opened.
    fn hold(&self, local: usize, peer: usize) -> Arc<AtomicBool> {
        self.gates.hold(name(local), name(peer))
    }

    /// Waits until `local` started `count` dials of `peer` from log position `since`, and
    /// returns them as [Self::dials] does.
    async fn dialed(
        &self,
        since: usize,
        local: usize,
        peer: usize,
        count: usize,
    ) -> Vec<(Suite, Option<Suite>)> {
        self.wait(&format!("{local} must dial {peer} {count} times"), |net| {
            net.dials(since, local, peer).len() >= count
        })
        .await;
        self.dials(since, local, peer)
    }

    /// Returns the position of the next event in the log.
    fn mark(&self) -> usize {
        self.journal.lock().len()
    }

    /// Returns the events logged from position `since`.
    fn events(&self, since: usize) -> Vec<Event<Name, Suite>> {
        self.journal.lock()[since..].to_vec()
    }

    /// Returns each dial `local` started to `peer` from log position `since`, as (peer
    /// suite, own suite).
    fn dials(&self, since: usize, local: usize, peer: usize) -> Vec<(Suite, Option<Suite>)> {
        self.events(since)
            .into_iter()
            .filter_map(|event| match event {
                Event::Dial {
                    local: l,
                    peer: p,
                    suite,
                    own,
                } if l == name(local) && p == name(peer) => Some((suite, own)),
                _ => None,
            })
            .collect()
    }

    /// Returns each dial `local` started to `peer` before the first connection of any two nodes
    /// opened, as [Self::dials] does.
    fn before_link(&self, local: usize, peer: usize) -> Vec<(Suite, Option<Suite>)> {
        self.events(0)
            .into_iter()
            .take_while(|event| !matches!(event, Event::Open(_)))
            .filter_map(|event| match event {
                Event::Dial {
                    local: l,
                    peer: p,
                    suite,
                    own,
                } if l == name(local) && p == name(peer) => Some((suite, own)),
                _ => None,
            })
            .collect()
    }

    /// Returns the connections opened between `a` and `b` from log position `since`,
    /// at either end.
    fn opened(&self, since: usize, a: usize, b: usize) -> Vec<Link<Name, Suite>> {
        self.links(since, a, b, true)
    }

    /// Returns the connections closed between `a` and `b` from log position `since`,
    /// at either end.
    fn closed(&self, since: usize, a: usize, b: usize) -> Vec<Link<Name, Suite>> {
        self.links(since, a, b, false)
    }

    fn links(&self, since: usize, a: usize, b: usize, open: bool) -> Vec<Link<Name, Suite>> {
        let between = |link: &Link<Name, Suite>| {
            let (l, p) = (node(&link.local), node(&link.peer));
            (l == a && p == b) || (l == b && p == a)
        };
        self.events(since)
            .into_iter()
            .filter_map(|event| match event {
                Event::Open(link) if open && between(&link) => Some(link),
                Event::Close(link) if !open && between(&link) => Some(link),
                _ => None,
            })
            .collect()
    }

    /// Returns the connections `local` holds to `peer` now.
    fn live(&self, local: usize, peer: usize) -> Vec<Link<Name, Suite>> {
        let mut live = Vec::new();
        for event in self.events(0) {
            match event {
                Event::Open(link) if link.local == name(local) && link.peer == name(peer) => {
                    live.push(link);
                }
                Event::Close(link) if link.local == name(local) && link.peer == name(peer) => {
                    let index = live
                        .iter()
                        .position(|l| *l == link)
                        .expect("closed after open");
                    live.remove(index);
                }
                _ => {}
            }
        }
        live
    }

    /// Returns `true` if both ends hold exactly one connection, under `pair`.
    fn linked(&self, pair: &Pair) -> bool {
        let [(a, _), (b, _)] = pair.ends;
        [(a, b), (b, a)].into_iter().all(|(local, peer)| {
            let live = self.live(local, peer);
            live.len() == 1 && pair.runs(&live[0])
        })
    }

    /// Returns the failures logged from position `since` at `local`, as (role, peer, peer
    /// suite, own suite, error).
    #[allow(clippy::type_complexity)]
    fn failures(
        &self,
        since: usize,
        local: usize,
    ) -> Vec<(Role, Option<Name>, Option<Suite>, Option<Suite>, String)> {
        self.events(since)
            .into_iter()
            .filter_map(|event| match event {
                Event::Fail {
                    local: l,
                    role,
                    peer,
                    suite,
                    own,
                    error,
                } if l == name(local) => Some((role, peer, suite, own, error)),
                _ => None,
            })
            .collect()
    }

    /// Returns each answer of the bouncer of `local` to a claim of `peer` from position
    /// `since`.
    fn answers(&self, since: usize, local: usize, peer: usize) -> Vec<Admission<Suite>> {
        self.events(since)
            .into_iter()
            .filter_map(|event| match event {
                Event::Answer {
                    local: l,
                    peer: p,
                    admission,
                } if l == name(local) && p == name(peer) => Some(admission),
                _ => None,
            })
            .collect()
    }

    /// Returns the events logged from position `since`, one line each, with each suite as
    /// `n<node>k<key>` and its entry.
    fn trace(&self, since: usize) -> String {
        let suite = |suite: &Suite| {
            for kind in [Kind::V0, Kind::V1] {
                if kind.suite(0, 0) == *suite {
                    return format!("{kind:?}");
                }
            }
            for kind in [
                Kind::Named(1),
                Kind::Named(2),
                Kind::Named(7),
                Kind::Named(8),
                Kind::Named(9),
            ] {
                for node in 0..4 {
                    for index in 0..KEYS {
                        if kind.suite(node, index) == *suite {
                            return format!("n{node}k{index}@{kind:?}");
                        }
                    }
                }
            }
            format!("{suite:?}")
        };
        let link = |link: &Link<Name, Suite>| {
            format!(
                "{} {:?} of {}: own {} peer {}",
                node(&link.local),
                link.role,
                node(&link.peer),
                suite(&link.own),
                suite(&link.suite)
            )
        };
        let mut lines = Vec::new();
        for (position, event) in self.events(since).into_iter().enumerate() {
            let line = match event {
                Event::Dial {
                    local,
                    peer,
                    suite: s,
                    own,
                } => format!(
                    "dial {} -> {}: own {:?} peer {}",
                    node(&local),
                    node(&peer),
                    own.as_ref().map(suite),
                    suite(&s)
                ),
                Event::Answer {
                    local,
                    peer,
                    admission,
                } => format!(
                    "answer {} to {}: {:?}",
                    node(&local),
                    node(&peer),
                    admission
                        .pairs
                        .iter()
                        .map(|(p, o)| (suite(p), o.as_ref().map(suite)))
                        .collect::<Vec<_>>()
                ),
                Event::Open(l) => format!("open {}", link(&l)),
                Event::Close(l) => format!("close {}", link(&l)),
                Event::Fail {
                    local,
                    role,
                    peer,
                    error,
                    ..
                } => format!(
                    "fail {} {role:?} of {:?}: {error}",
                    node(&local),
                    peer.as_ref().map(node)
                ),
                Event::Signed { local, own, held } => {
                    format!("sign {} own {} held {held}", node(&local), suite(&own))
                }
                Event::Verified {
                    local,
                    name,
                    suite: s,
                    valid,
                } => format!(
                    "verify {} of {} under {:?}: {valid}",
                    node(&local),
                    node(&name),
                    s.as_ref().map(suite)
                ),
            };
            lines.push(format!("{:>5} {:>8?} {line}", since + position, ""));
        }
        lines.join("\n")
    }

    /// Waits until `done` holds, checking every 50ms. Panics with `what` if it does not hold
    /// within a minute.
    async fn wait(&self, what: &str, mut done: impl FnMut(&Self) -> bool) {
        let deadline = self.context.current() + Duration::from_secs(60);
        while !done(self) {
            assert!(self.context.current() < deadline, "{what}");
            self.context.sleep(Duration::from_millis(50)).await;
        }
    }

    /// Waits until both ends of `pair` hold exactly one connection, under it.
    async fn link(&self, pair: &Pair) {
        self.wait(&format!("must link under {pair:?}"), |net| net.linked(pair))
            .await;
    }

    /// Starts broadcasting `stage` and waits until it has arrived over every ordered pair of
    /// `nodes`.
    async fn exchange(&self, stage: u8, nodes: &[usize]) {
        self.stage.store(stage, Ordering::Relaxed);
        self.wait("messages must flow between every two nodes", |net| {
            let delivered = net.delivered.lock();
            nodes.iter().all(|a| {
                nodes
                    .iter()
                    .filter(|b| a != *b)
                    .all(|b| delivered.contains(&(stage, name(*a), name(*b))))
            })
        })
        .await;
    }

    /// Waits until the link of `old` moved to `new`, and checks the move from log position
    /// `since`: exactly one connection opened at each end, under `new`, one end dialing. Each end
    /// closed its connection under `old` once, only after the connection under `new` opened at
    /// that end, so each end held a connection at every point. No other connection between the two
    /// nodes closed.
    async fn moved(&self, since: usize, old: &Pair, new: &Pair) {
        let [(a, _), (b, _)] = new.ends;
        let deadline = self.context.current() + Duration::from_secs(60);
        while !(self.linked(new) && self.closed(since, a, b).len() == 2) {
            assert!(
                self.context.current() < deadline,
                "link must move from {old:?} to {new:?}:\n{}",
                self.trace(since)
            );
            self.context.sleep(Duration::from_millis(50)).await;
        }

        // Exactly one connection opened at each end, under the new pair, by one dial.
        let opened = self.opened(since, a, b);
        assert_eq!(
            opened.len(),
            2,
            "one connection must open per end: {opened:?}"
        );
        assert!(opened.iter().all(|link| new.runs(link)));
        assert_ne!(opened[0].local, opened[1].local);
        assert_ne!(opened[0].role, opened[1].role);

        // Each end closed the old connection once, after its new one opened.
        let closed = self.closed(since, a, b);
        assert!(closed.iter().all(|link| old.runs(link)), "{closed:?}");
        assert_ne!(closed[0].local, closed[1].local);
        self.never_down(since, a, b);
    }

    /// Waits until the link of `old` moved to `new` when both nodes may dial, and checks the
    /// move from log position `since`. Two dials that cross both fail, so the nodes may lose the
    /// link and connect again under `old` before they move:
    ///
    /// ```text
    ///   end state      one connection per end, under `new`
    ///   connections    each under `old` or `new`
    ///   first close    of a connection under `old` at one end comes after a connection under
    ///                  `new` opened at that end
    /// ```
    ///
    /// Later closes are not checked. After a lost link a node may connect under `old` again and
    /// the far end may turn that connection down right after its handshake, while its own
    /// reservation cools down.
    async fn moved_crossing(&self, since: usize, old: &Pair, new: &Pair) {
        let [(a, _), (b, _)] = new.ends;
        let deadline = self.context.current() + Duration::from_secs(60);
        while !self.linked(new) {
            assert!(
                self.context.current() < deadline,
                "link must move from {old:?} to {new:?}:\n{}",
                self.trace(since)
            );
            self.context.sleep(Duration::from_millis(50)).await;
        }

        // Every connection opened or closed ran under one of the two pairs.
        let opened = self.opened(since, a, b);
        assert!(
            opened.iter().all(|link| old.runs(link) || new.runs(link)),
            "{}",
            self.trace(since)
        );
        let closed = self.closed(since, a, b);
        assert!(
            closed.iter().all(|link| old.runs(link) || new.runs(link)),
            "{}",
            self.trace(since)
        );

        // Each end first closed a connection under the old pair only after a connection under
        // the new pair opened there.
        for end in [a, b] {
            let mut replaced = false;
            for event in self.events(since) {
                match event {
                    Event::Open(link) if link.local == name(end) && new.runs(&link) => {
                        replaced = true;
                    }
                    Event::Close(link) if link.local == name(end) && old.runs(&link) => {
                        assert!(
                            replaced,
                            "{end} must close a connection under the old pair after one under \
                             the new pair opened:\n{}",
                            self.trace(since)
                        );
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    /// Checks that from log position `since` each of `a` and `b` held a connection to the other
    /// at every point of the log.
    fn never_down(&self, since: usize, a: usize, b: usize) {
        for (local, peer) in [(a, b), (b, a)] {
            let (local, peer) = (name(local), name(peer));
            let mut held = 0usize;
            for (position, event) in self.events(0).into_iter().enumerate() {
                match event {
                    Event::Open(link) if link.local == local && link.peer == peer => held += 1,
                    Event::Close(link) if link.local == local && link.peer == peer => {
                        held -= 1;
                        assert!(
                            held > 0 || position < since,
                            "{} must hold a connection to {} at log position {position}",
                            node(&local),
                            node(&peer)
                        );
                    }
                    _ => {}
                }
            }
        }
    }

    /// Waits [QUIET] and checks that neither `a` nor `b` dialed the other or opened or closed a
    /// connection to it meanwhile.
    async fn quiet(&self, a: usize, b: usize) {
        let since = self.mark();
        self.context.sleep(QUIET).await;
        assert_eq!(self.dials(since, a, b), [], "{a} must not dial {b}");
        assert_eq!(self.dials(since, b, a), [], "{b} must not dial {a}");
        assert_eq!(self.opened(since, a, b), [], "no connection may open");
        assert_eq!(self.closed(since, a, b), [], "no connection may close");
    }

    /// Returns the value of counter `metric` of node `local` for `peer`, or 0 if unset.
    fn counter(&self, local: usize, metric: &str, peer: usize) -> u64 {
        let label = format!("peer=\"{}\"", name(peer));
        let index = format!("index=\"{local}\"");
        self.context
            .encode()
            .lines()
            .find(|line| line.contains(metric) && line.contains(&label) && line.contains(&index))
            .and_then(|line| line.split_whitespace().last())
            .map_or(0, |value| value.parse().unwrap())
    }

    /// Dials `peer` from outside its network with the handshake of `local`, under `suite` and
    /// `own`, as a redundant dial of `local` would. Returns the error of the dial, if any.
    async fn probe(
        &self,
        local: usize,
        peer: usize,
        suite: Suite,
        own: Suite,
    ) -> Result<(), String> {
        let handshake = self.nodes[local].as_ref().unwrap().handshake.clone();
        let (namespace, limit) = self
            .session
            .lock()
            .clone()
            .expect("a node must have dialed or listened");
        let (sink, stream) = self.context.dial(socket(peer)).await.unwrap();
        handshake
            .dial(
                self.context.child("probe"),
                &namespace,
                limit,
                name(peer),
                suite,
                Some(own),
                stream,
                sink,
            )
            .await
            .map(|_| ())
            .map_err(|error| format!("{error:?}"))
    }
}

/// Runs `test` on a fresh deterministic runtime.
fn run<F: Future<Output = ()> + Send + 'static>(test: impl FnOnce(deterministic::Context) -> F) {
    deterministic::Runner::timed(Duration::from_secs(600)).start(test);
}

/// Byte of the named entry most tests register.
const BYTE: Kind = Kind::Named(1);

/// Checks an online key change within one scheme byte. Every node holds its old and new keys
/// from the start. Set 1 gives node 2 a new key under the same byte as set 0:
///
/// ```text
///   set   0    1    2
///   0     k0   k0   k0
///   1     k0   k0   k1      links 0-2 and 1-2 move to node 2's k1, link 0-1 stays
///   2     k0   k0   k1      evicts set 0: nothing opens or closes
/// ```
///
/// Each link to node 2 moves with no restart, each end closes its old connection only after its
/// new one opened, and messages keep flowing.
async fn key_change_within_one_byte(context: deterministic::Context, mode: Mode) {
    {
        let mut net = Net::new(&context, 3, 2);
        net.start_all();
        let all = [0, 1, 2];

        // Every node registers set 0 and links under the k0 keys.
        net.spread(&set(0, BYTE, &[(0, 0), (1, 0), (2, 0)]), mode);
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            net.link(&pair(BYTE, (a, 0), (b, 0))).await;
        }
        net.exchange(0, &all).await;

        // Set 1 gives node 2 its key k1. Both links to node 2 move, the link 0-1 stays.
        let since = net.mark();
        net.spread(&set(1, BYTE, &[(0, 0), (1, 0), (2, 1)]), mode);
        for a in [0, 1] {
            let (old, new) = (pair(BYTE, (a, 0), (2, 0)), pair(BYTE, (a, 0), (2, 1)));
            net.shift(since, &old, &new, mode).await;
        }
        assert_eq!(net.opened(since, 0, 1), []);
        assert_eq!(net.closed(since, 0, 1), []);
        net.exchange(1, &all).await;
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            net.quiet(a, b).await;
        }

        // Set 2 evicts set 0, the last that registered node 2's k0. Nothing opens or closes.
        let since = net.mark();
        net.spread(&set(2, BYTE, &[(0, 0), (1, 0), (2, 1)]), mode);
        net.exchange(2, &all).await;
        context.sleep(QUIET).await;
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            assert_eq!(net.opened(since, a, b), []);
            assert_eq!(net.closed(since, a, b), []);
        }
    }
}

#[test_traced]
fn key_change_within_one_byte_moves_links_once_one_way() {
    run(|context| key_change_within_one_byte(context, Mode::OneWay));
}

#[test_traced]
fn key_change_within_one_byte_moves_links_when_both_dial() {
    run(|context| key_change_within_one_byte(context, Mode::Both));
}

/// Checks that when one set changes the key of every node, every link moves to the new keys of
/// both ends, and then no node dials again.
async fn every_node_changes_key(context: deterministic::Context, mode: Mode) {
    {
        let mut net = Net::new(&context, 3, 4);
        net.start_all();
        let all = [0, 1, 2];
        net.spread(&set(0, BYTE, &[(0, 0), (1, 0), (2, 0)]), mode);
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            net.link(&pair(BYTE, (a, 0), (b, 0))).await;
        }
        net.exchange(0, &all).await;

        // Set 1 gives every node its key k1. Every link moves.
        let since = net.mark();
        net.spread(&set(1, BYTE, &[(0, 1), (1, 1), (2, 1)]), mode);
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            let (old, new) = (pair(BYTE, (a, 0), (b, 0)), pair(BYTE, (a, 1), (b, 1)));
            net.shift(since, &old, &new, mode).await;
        }
        net.exchange(1, &all).await;
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            net.quiet(a, b).await;
        }
    }
}

#[test_traced]
fn every_node_changes_key_in_one_set_one_way() {
    run(|context| every_node_changes_key(context, Mode::OneWay));
}

#[test_traced]
fn every_node_changes_key_in_one_set_when_both_dial() {
    run(|context| every_node_changes_key(context, Mode::Both));
}

/// Which node of [own_key_change] registers set 11 first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum First {
    /// Node 0, whose key changes.
    Changer,
    /// Node 1, which keeps its key.
    Peer,
}

/// Checks a change of node 0's own key alone. Set 11 names node 0 alone, so node 1 keeps its key
/// k0 of set 10:
///
/// ```text
///   set   0    1
///   10    k0   k0      linked under (k0, k0)
///   11    k1   -       the link moves to (k1, k0)
/// ```
///
/// The node that registers set 11 first dials under (k1, k0). The other, which tracks set 10
/// alone, refuses it before the Syn: its bouncer admits nothing while its link ranks first. The
/// link stays and carries messages. Once both registered set 11 the link moves and dialing stops.
/// In [Mode::OneWay] the node that registers first is the only one that dials: the other names it
/// as secondary.
async fn own_key_change(context: deterministic::Context, first: First, mode: Mode) {
    let mut net = Net::new(&context, 2, 4);
    net.start_all();
    let (old, new) = (pair(BYTE, (0, 0), (1, 0)), pair(BYTE, (0, 1), (1, 0)));
    let (ahead, behind) = match first {
        First::Changer => (0, 1),
        First::Peer => (1, 0),
    };
    let secondary = if mode == Mode::OneWay {
        vec![ahead]
    } else {
        Vec::new()
    };
    let start = set(10, BYTE, &[(0, 0), (1, 0)]);
    net.register(ahead, &start, &[]);
    net.register(behind, &start, &secondary);
    net.link(&old).await;
    let linked = net.mark();
    net.exchange(0, &[0, 1]).await;

    // The first node registers set 11 and dials under the new pair. The other refuses each dial
    // before the Syn. No connection opens or closes, and messages flow.
    let since = net.mark();
    let next = set(11, BYTE, &[(0, 1)]);
    net.register(ahead, &next, &[]);
    net.wait("the node ahead must dial twice", |net| {
        net.dials(since, ahead, behind).len() >= 2
    })
    .await;
    net.exchange(1, &[0, 1]).await;
    for (suite, own) in net.dials(since, ahead, behind) {
        assert!(
            new.dialed(ahead, behind, &suite, &own),
            "dials must run under the new pair"
        );
    }
    assert_eq!(
        net.dials(linked, behind, ahead),
        [],
        "the node behind has nothing to dial"
    );
    for (role, peer, _, _, error) in net.failures(since, behind) {
        assert_eq!((role, peer), (Role::Listener, Some(name(ahead))));
        assert!(error.contains("PeerRejected"), "{error}");
    }
    assert!(
        net.answers(since, behind, ahead)
            .iter()
            .all(|a| a.pairs.is_empty())
    );
    assert_eq!(net.opened(since, 0, 1), []);
    assert_eq!(net.closed(since, 0, 1), []);

    // The other node registers set 11. The link moves and dialing stops.
    let since = net.mark();
    net.register(behind, &next, &secondary);
    net.shift(since, &old, &new, mode).await;
    net.exchange(2, &[0, 1]).await;
    net.quiet(0, 1).await;
    if mode == Mode::OneWay {
        assert_eq!(
            net.dials(0, behind, ahead),
            [],
            "the node behind never dials"
        );
    }
}

#[test_traced]
fn own_key_change_when_the_changer_registers_first_one_way() {
    run(|context| own_key_change(context, First::Changer, Mode::OneWay));
}

#[test_traced]
fn own_key_change_when_the_peer_registers_first_one_way() {
    run(|context| own_key_change(context, First::Peer, Mode::OneWay));
}

#[test_traced]
fn own_key_change_when_the_changer_registers_first_and_both_dial() {
    run(|context| own_key_change(context, First::Changer, Mode::Both));
}

#[test_traced]
fn own_key_change_when_the_peer_registers_first_and_both_dial() {
    run(|context| own_key_change(context, First::Peer, Mode::Both));
}

/// Checks the own key change of [own_key_change] while node 1 tracks set 10 alone for a long
/// time. Node 0 keeps trying to replace the link under (k1, k0): each attempt fails and counts as
/// a replacement failure, the link never closes and carries messages. After node 1 registers set
/// 11 the link moves once. Only node 0 dials.
#[test_traced]
fn own_key_change_waits_for_a_peer_that_tracks_only_the_old_set() {
    run(|context| async move {
        let mut net = Net::new(&context, 2, 4);
        net.start_all();
        let (old, new) = (pair(BYTE, (0, 0), (1, 0)), pair(BYTE, (0, 1), (1, 0)));
        net.track_one_way(&set(10, BYTE, &[(0, 0), (1, 0)]));
        net.link(&old).await;

        // Node 0 registers set 11 and fails to replace the link many times.
        let since = net.mark();
        let linked = since;
        let next = set(11, BYTE, &[(0, 1)]);
        net.register(0, &next, &[]);
        context.sleep(QUIET).await;
        net.exchange(1, &[0, 1]).await;
        let attempts = net.dials(since, 0, 1);
        assert!(
            attempts.len() >= 10,
            "node 0 must keep trying: {}",
            attempts.len()
        );
        assert!(
            attempts
                .iter()
                .all(|(suite, own)| new.dialed(0, 1, suite, own))
        );
        let failures = net.counter(0, "replacement_failures", 1);
        assert!(
            failures >= 10,
            "each attempt must count as a replacement failure: {failures}"
        );
        assert_eq!(net.closed(linked, 0, 1), [], "the link must never close");
        assert_eq!(net.opened(since, 0, 1), []);

        // Node 1 registers set 11 and the link moves once.
        let since = net.mark();
        net.register(1, &next, &[0]);
        net.moved(since, &old, &new).await;
        net.quiet(0, 1).await;
    });
}

/// Checks a move to another entry under the same keys: set 21 gives both nodes the keys of set 20
/// under another scheme byte, and the link is replaced.
async fn entry_change_with_the_same_keys(context: deterministic::Context, mode: Mode) {
    let mut net = Net::new(&context, 2, 4);
    net.start_all();
    let (one, two) = (Kind::Named(1), Kind::Named(2));
    net.spread(&set(20, one, &[(0, 0), (1, 0)]), mode);
    net.link(&pair(one, (0, 0), (1, 0))).await;

    let since = net.mark();
    net.spread(&set(21, two, &[(0, 0), (1, 0)]), mode);
    let (old, new) = (pair(one, (0, 0), (1, 0)), pair(two, (0, 0), (1, 0)));
    net.shift(since, &old, &new, mode).await;
    net.exchange(1, &[0, 1]).await;
    net.quiet(0, 1).await;
}

#[test_traced]
fn entry_change_with_the_same_keys_replaces_the_link_once_one_way() {
    run(|context| entry_change_with_the_same_keys(context, Mode::OneWay));
}

#[test_traced]
fn entry_change_with_the_same_keys_replaces_the_link_when_both_dial() {
    run(|context| entry_change_with_the_same_keys(context, Mode::Both));
}

/// How the newer set of [behind_dials_ahead] and [ahead_falls_back] differs from the older.
#[derive(Clone, Copy, Debug)]
enum Change {
    /// New keys for both nodes under the same scheme byte.
    Key,
    /// New keys for both nodes under another scheme byte.
    Entry,
}

impl Change {
    /// Returns the sets 0 and 1 of the change, and the pairs of their keys.
    fn sets(self) -> ([Set; 2], [Pair; 2]) {
        let newer = match self {
            Self::Key => BYTE,
            Self::Entry => Kind::Named(2),
        };
        (
            [
                set(0, BYTE, &[(0, 0), (1, 0)]),
                set(1, newer, &[(0, 1), (1, 1)]),
            ],
            [pair(BYTE, (0, 0), (1, 0)), pair(newer, (0, 1), (1, 1))],
        )
    }
}

/// Checks that a node behind reaches a node ahead by dialing the pair it knows. Node 0 is ahead:
/// it tracks sets 0 and 1 and names node 1 as secondary, so it never dials node 1. Node 1 tracks
/// set 0 alone and dials (k0, k0), which node 0 answers. Once node 1 registers set 1 it dials
/// again, the link moves to (k1, k1) once, and dialing stops.
async fn behind_dials_ahead(context: deterministic::Context, change: Change) {
    let mut net = Net::new(&context, 2, 4);
    net.start_all();
    let ([older, newer], [old, new]) = change.sets();

    // Node 0 tracks both sets with node 1 as secondary. Node 1 tracks set 0 and dials.
    net.register(0, &older, &[1]);
    net.register(0, &newer, &[1]);
    net.register(1, &older, &[]);
    net.link(&old).await;
    net.exchange(0, &[0, 1]).await;
    let opened = net.opened(0, 0, 1);
    assert!(
        opened.iter().all(|link| old.runs(link)),
        "every connection must run under the old pair: {opened:?}"
    );
    assert!(
        opened
            .iter()
            .all(|link| (link.role == Role::Dialer) == (link.local == name(1))),
        "node 1 must dial every connection"
    );

    // Node 1 registers set 1 and moves the link once. Node 0 never dialed node 1.
    let since = net.mark();
    net.register(1, &newer, &[]);
    net.moved(since, &old, &new).await;
    net.quiet(0, 1).await;
    assert_eq!(net.dials(0, 0, 1), [], "node 0 must never dial node 1");
}

#[test_traced]
fn behind_dials_ahead_across_a_key_change() {
    run(|context| behind_dials_ahead(context, Change::Key));
}

#[test_traced]
fn behind_dials_ahead_across_an_entry_change() {
    run(|context| behind_dials_ahead(context, Change::Entry));
}

/// Checks that a node reaches a peer that admits fewer handshakes from its address than the
/// cooldown lets the node dial. Every node admits one handshake a second from an address, dials
/// on a 700ms tick and may reserve a peer again after 100ms ([Pace::tight]). Node 1 tracks set 0
/// alone and names node 0 as secondary, so it never dials node 0. Node 0 dials node 1 and links
/// under the pair of set 0, and messages flow.
///
/// A node with several pairs to dial a peer under does not dial that peer again before a
/// listener with its own settings would admit another handshake. The figure names node 0 A and
/// node 1 B, and the pairs of sets 1 and 0 new and old:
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
// Node 0 tracks sets 0 and 1 and falls back to the pair of set 0.
#[case::ahead(true)]
// Node 0 tracks set 0 alone. Its one pair connects at the first dial, as without a quota.
#[case::one_pair(false)]
#[test_traced]
fn node_reaches_a_peer_that_admits_few_handshakes(#[case] ahead: bool) {
    run(move |context| async move {
        let mut net = Net::new(&context, 2, 4);
        net.pace = Pace::tight();
        net.start_all();
        let ([older, newer], [old, new]) = Change::Key.sets();

        // Node 1 tracks set 0 with node 0 as secondary. Node 0 dials.
        net.register(1, &older, &[0]);
        net.register(0, &older, &[]);
        if ahead {
            net.register(0, &newer, &[]);
        }
        net.link(&old).await;
        net.exchange(0, &[0, 1]).await;

        // Node 0 dialed its newest pair first and linked at its next dial. Later dials of node 0
        // are for the new pair, to replace the link. Node 1 never dialed.
        let dials = net.dials(0, 0, 1);
        let linked = if ahead {
            assert!(new.dialed(0, 1, &dials[0].0, &dials[0].1), "{dials:?}");
            &dials[1]
        } else {
            assert_eq!(dials.len(), 1, "{dials:?}");
            &dials[0]
        };
        assert!(old.dialed(0, 1, &linked.0, &linked.1), "{dials:?}");
        assert_eq!(net.dials(0, 1, 0), [], "node 1 never dials");
    });
}

/// Checks that a node reaches a peer that admits few handshakes when its dials take uneven
/// time to arrive. Node 1 tracks set 0 alone and names node 0 as secondary, so it never dials
/// node 0. Node 0 tracks sets 0 and 1, dials node 1 through a relay, and links under the pair of
/// set 0 ([Pace::slow]).
///
/// A node measures the time to its next dial of a peer with several pairs from the end of its
/// last failed dial. The listener charged its quota before that dial ended, however long the
/// dial took to arrive. The figure names node 0 A and node 1 B, and the pairs of sets 1 and 0
/// new and old:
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
// Three ticks take 20ms more than the second in which node 1 admits no other handshake.
#[case::short_margin(340, 10, [45, 5])]
// One tick takes 120ms more than that second, and every other dial takes 190ms longer to
// arrive. A dial of the old pair made one tick after the new pair was reserved arrives 930ms
// after node 1 admitted the new pair.
#[case::long_delay(1_120, 100, [200, 10])]
#[test_traced]
fn node_reaches_a_peer_its_dials_reach_after_uneven_delays(
    #[case] tick: u64,
    #[case] cooldown: u64,
    #[case] delays: [u64; 2],
) {
    run(move |context| async move {
        let mut net = Net::new(&context, 2, 4);
        net.pace = Pace::slow(tick, cooldown);
        let delays = delays.map(Duration::from_millis);
        net.start_all();
        net.relay(0, 1, &delays);
        let ([older, newer], [old, new]) = Change::Key.sets();

        // Node 1 tracks set 0 with node 0 as secondary. Node 0 tracks both sets and dials.
        net.register(1, &older, &[0]);
        net.register(0, &older, &[]);
        net.register(0, &newer, &[]);
        net.link(&old).await;
        net.exchange(0, &[0, 1]).await;

        // Node 0 dialed its newest pair first and linked at its next dial. Node 1 never dialed.
        let dials = net.dials(0, 0, 1);
        assert!(new.dialed(0, 1, &dials[0].0, &dials[0].1), "{dials:?}");
        assert!(old.dialed(0, 1, &dials[1].0, &dials[1].1), "{dials:?}");
        assert_eq!(net.dials(0, 1, 0), [], "node 1 never dials");
    });
}

/// Checks that a node ahead reaches a node behind by falling back to an older pair. Node 1 is
/// behind: it tracks set 0 alone and names node 0 as secondary, so it never dials node 0. Node 0
/// tracks sets 0 and 1. Its first dial under (k1, k1) is refused before the Syn, and its next dial
/// under (k0, k0) connects. Once node 1 registers set 1, node 0 moves the link to (k1, k1) once and
/// dialing stops.
async fn ahead_falls_back(context: deterministic::Context, change: Change, refusal: &str) {
    let mut net = Net::new(&context, 2, 4);
    net.start_all();
    let ([older, newer], [old, new]) = change.sets();

    // Node 1 tracks set 0 with node 0 as secondary. Node 0 tracks both sets and dials.
    net.register(1, &older, &[0]);
    net.register(0, &older, &[]);
    net.register(0, &newer, &[]);
    net.link(&old).await;
    net.exchange(0, &[0, 1]).await;

    // The first dial ran under the new pair and node 1 refused it before the Syn. The second ran
    // under the old pair and connected.
    let dials = net.dials(0, 0, 1);
    assert!(new.dialed(0, 1, &dials[0].0, &dials[0].1), "{dials:?}");
    assert!(old.dialed(0, 1, &dials[1].0, &dials[1].1), "{dials:?}");
    let failures = net.failures(0, 1);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].4.contains(refusal), "{failures:?}");
    let opened = net.opened(0, 0, 1);
    assert_eq!(opened.len(), 2);
    assert!(opened.iter().all(|link| old.runs(link)));
    assert!(
        opened
            .iter()
            .all(|link| (link.role == Role::Dialer) == (link.local == name(0)))
    );

    // Node 1 registers set 1. Node 0 moves the link once. Node 1 never dialed node 0.
    let since = net.mark();
    net.register(1, &newer, &[0]);
    net.moved(since, &old, &new).await;
    net.quiet(0, 1).await;
    assert_eq!(net.dials(0, 1, 0), [], "node 1 must never dial node 0");
}

#[test_traced]
fn ahead_falls_back_across_a_key_change() {
    run(|context| ahead_falls_back(context, Change::Key, "UnacceptedKey"));
}

#[test_traced]
fn ahead_falls_back_across_an_entry_change() {
    run(|context| ahead_falls_back(context, Change::Entry, "UnacceptedScheme"));
}

/// Checks that a node that dials a peer that is down cycles through the candidate pairs in order:
/// the preferred pair (k1, k1) of set 1, then the pair (k0, k0) of set 0, then (k1, k1) again.
/// Its link to a third node stays and nothing opens or closes.
#[test_traced]
fn dials_to_a_peer_that_is_down_cycle_through_the_pairs() {
    run(|context| async move {
        let mut net = Net::new(&context, 3, 4);
        net.start(0);
        net.start(2);

        // Node 1 is down: its address accepts connections and drops them at once.
        let mut listener = context.bind(socket(1)).await.unwrap();
        context.child("down").spawn(|_| async move {
            while let Ok(connection) = listener.accept().await {
                drop(connection);
            }
        });

        // Nodes 0 and 2 track sets 0 and 1 and link under set 1.
        let older = set(0, BYTE, &[(0, 0), (1, 0), (2, 0)]);
        let newer = set(1, BYTE, &[(0, 1), (1, 1), (2, 1)]);
        for index in [0, 2] {
            net.register(index, &older, &[]);
            net.register(index, &newer, &[]);
        }
        net.link(&pair(BYTE, (0, 1), (2, 1))).await;
        let linked = net.mark();

        // Node 0 dials node 1 under the newest pair, then the older, then the newest again.
        net.wait("node 0 must dial node 1 six times", |net| {
            net.dials(0, 0, 1).len() >= 6
        })
        .await;
        let (new, old) = (pair(BYTE, (0, 1), (1, 1)), pair(BYTE, (0, 0), (1, 0)));
        for (attempt, (suite, own)) in net.dials(0, 0, 1).iter().enumerate() {
            let expected = if attempt % 2 == 0 { &new } else { &old };
            assert!(expected.dialed(0, 1, suite, own), "attempt {attempt}");
        }
        assert_eq!(net.opened(linked, 0, 2), []);
        assert_eq!(net.closed(linked, 0, 2), []);
        net.exchange(1, &[0, 2]).await;
    });
}

/// Checks admission before the Syn when one node is ahead by one key. Node 0 holds k0 and k1 and
/// node 1 holds k0. Set 1 gives node 0 its k1:
///
/// ```text
///   set   0    1
///   0     k0   k0      linked under (k0, k0)
///   1     k1   k0      node 1 learns it first and dials (k1, k0)
/// ```
///
/// Node 0 tracks set 0 alone and refuses the dial before the Syn, so the link stays. After node 0
/// learns set 1 the link moves once. Node 0 names node 1 as secondary, so only node 1 dials.
#[test_traced]
fn early_dial_under_a_new_key_is_refused_and_the_link_stays() {
    run(|context| async move {
        let mut net = Net::new(&context, 2, 4);
        net.start_all();
        let (old, new) = (pair(BYTE, (0, 0), (1, 0)), pair(BYTE, (0, 1), (1, 0)));
        let start = set(0, BYTE, &[(0, 0), (1, 0)]);
        net.register(0, &start, &[1]);
        net.register(1, &start, &[]);
        net.link(&old).await;

        // Node 1 learns set 1 and dials under (k1, k0). Node 0 refuses each dial before the Syn.
        let since = net.mark();
        let next = set(1, BYTE, &[(0, 1), (1, 0)]);
        net.register(1, &next, &[]);
        net.wait("node 1 must dial twice", |net| {
            net.dials(since, 1, 0).len() >= 2
        })
        .await;
        net.exchange(1, &[0, 1]).await;
        assert!(
            net.dials(since, 1, 0)
                .iter()
                .all(|(suite, own)| new.dialed(1, 0, suite, own))
        );
        let answers = net.answers(since, 0, 1);
        assert!(!answers.is_empty() && answers.iter().all(|a| a.pairs.is_empty()));
        assert!(
            net.failures(since, 0)
                .iter()
                .all(|(_, _, _, _, error)| error.contains("PeerRejected"))
        );
        assert_eq!(net.closed(since, 0, 1), []);

        // Node 0 learns set 1 and the link moves once.
        let since = net.mark();
        net.register(0, &next, &[1]);
        net.moved(since, &old, &new).await;
        net.quiet(0, 1).await;
        assert_eq!(net.dials(0, 0, 1), [], "node 0 never dials");
    });
}

/// Checks admission before the Syn of a pair behind the preferred one. Each node tracks three sets:
///
/// ```text
///   set   0    1
///   0     k0   k0      linked under (k0, k0)
///   1     k1   k1
///   2     k0   k2
/// ```
///
/// Node 0 tracks the three sets and names node 1 as secondary, so only node 1 dials. Node 1 tracks
/// sets 0 and 1 and dials (k1, k1). Node 0 admits exactly the pairs ahead of its link, (k0, k2)
/// and (k1, k1), so the link moves to (k1, k1). Once node 1 learns set 2 it moves to (k0, k2).
#[test_traced]
fn dial_under_a_pair_behind_the_preferred_one_is_admitted() {
    run(|context| async move {
        let mut net = Net::new(&context, 2, 3);
        net.start_all();
        let sets = [
            set(0, BYTE, &[(0, 0), (1, 0)]),
            set(1, BYTE, &[(0, 1), (1, 1)]),
            set(2, BYTE, &[(0, 0), (1, 2)]),
        ];
        let pairs = [
            pair(BYTE, (0, 0), (1, 0)),
            pair(BYTE, (0, 1), (1, 1)),
            pair(BYTE, (0, 0), (1, 2)),
        ];
        net.register(0, &sets[0], &[1]);
        net.register(1, &sets[0], &[]);
        net.link(&pairs[0]).await;
        net.register(0, &sets[1], &[1]);
        net.register(0, &sets[2], &[1]);

        // Node 1 learns set 1 and dials (k1, k1). Node 0 admits the two pairs ahead of its link.
        let since = net.mark();
        net.register(1, &sets[1], &[]);
        net.moved(since, &pairs[0], &pairs[1]).await;
        let answers = net.answers(since, 0, 1);
        assert_eq!(
            answers[0].pairs,
            [
                (pairs[2].suite(1), Some(pairs[2].suite(0))),
                (pairs[1].suite(1), Some(pairs[1].suite(0))),
            ]
        );
        net.exchange(1, &[0, 1]).await;

        // Node 1 learns set 2 and the link moves again. Node 0 never dialed.
        let since = net.mark();
        net.register(1, &sets[2], &[]);
        net.moved(since, &pairs[1], &pairs[2]).await;
        net.quiet(0, 1).await;
        assert_eq!(net.dials(0, 0, 1), []);
    });
}

/// Checks a set that names a key its node does not hold. Node 0 holds k0 alone, and set 1 gives
/// it k1. Only handshakes that need node 0's k1 fail: node 0's dials under it fail at once, and
/// node 0 refuses dials to it before the Syn. Each node falls back to set 0, every link comes up
/// under k0, nothing panics, and no link closes.
#[test_traced]
fn a_key_the_node_does_not_hold_fails_only_the_handshakes_that_need_it() {
    run(|context| async move {
        let mut net = Net::new(&context, 3, 4);
        net.held[0] = vec![0];
        net.start_all();
        net.track(&set(0, BYTE, &[(0, 0), (1, 0), (2, 0)]));
        net.track(&set(1, BYTE, &[(0, 1), (1, 0), (2, 0)]));
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            net.link(&pair(BYTE, (a, 0), (b, 0))).await;
        }
        net.exchange(0, &[0, 1, 2]).await;
        let linked = net.mark();
        context.sleep(QUIET).await;
        net.exchange(1, &[0, 1, 2]).await;

        // No link closed. Node 0 dialed under k1 and refused dials to k1, and each failed. Nodes
        // 1 and 2 failed only dials to node 0's k1, and listens that node 0 dropped before its
        // claim.
        let unheld = BYTE.suite(0, 1);
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            assert_eq!(net.closed(linked, a, b), []);
        }
        let failures = net.failures(linked, 0);
        assert!(
            failures
                .iter()
                .any(|(role, _, _, own, _)| *role == Role::Dialer && *own == Some(unheld.clone()))
        );
        assert!(
            failures.iter().any(
                |(role, _, _, _, error)| *role == Role::Listener && error.contains("UnheldKey")
            )
        );
        for (role, _, _, own, error) in failures {
            match role {
                Role::Dialer => assert_eq!(own, Some(unheld.clone())),
                Role::Listener => assert!(
                    error.contains("UnheldKey") || error.contains("PeerRejected"),
                    "{error}"
                ),
            }
        }
        for local in [1, 2] {
            for (role, peer, suite, _, _) in net.failures(linked, local) {
                match role {
                    Role::Dialer => {
                        assert_eq!((peer, suite), (Some(name(0)), Some(unheld.clone())));
                    }
                    // Node 0 fails its dial under k1 before it sends a claim.
                    Role::Listener => assert_eq!(peer, None),
                }
            }
        }
        assert_eq!(net.dials(linked, 1, 2), []);
        assert_eq!(net.dials(linked, 2, 1), []);
    });
}

/// Checks that two nodes that track the same two sets, which give each a different key, settle:
/// after they link under the newest pair, neither dials nor opens a connection again.
#[test_traced]
fn nodes_that_track_the_same_sets_settle() {
    run(|context| async move {
        let mut net = Net::new(&context, 2, 4);
        net.start_all();
        net.track(&set(0, BYTE, &[(0, 0), (1, 0)]));
        net.track(&set(1, BYTE, &[(0, 1), (1, 1)]));
        net.link(&pair(BYTE, (0, 1), (1, 1))).await;
        net.quiet(0, 1).await;
        net.quiet(0, 1).await;
        net.exchange(0, &[0, 1]).await;
    });
}

/// Checks legacy suites alone: sets 0 and 1 register one keyed SAKE V1
/// suite, so each peer has one candidate pair. Linked nodes never dial again, and a listener
/// admits nothing while it holds a link.
#[test_traced]
fn legacy_suites_alone_dial_once() {
    run(|context| async move {
        let mut net = Net::new(&context, 2, 4);
        net.start_all();
        let link = pair(Kind::V1, (0, 0), (1, 0));
        net.track(&set(0, Kind::V1, &[(0, 0), (1, 0)]));
        net.track(&set(1, Kind::V1, &[(0, 0), (1, 0)]));
        net.link(&link).await;
        net.quiet(0, 1).await;

        // A redundant dial of node 1 is refused before node 0 answers it, and the link stays.
        let since = net.mark();
        let suite = Kind::V1.suite(0, 0);
        let refused = net.probe(1, 0, suite.clone(), suite).await.unwrap_err();
        assert!(refused.contains("RecvFailed"), "{refused}");
        assert_eq!(net.answers(since, 0, 1), [Admission::new(Vec::new())]);
        let failures = net.failures(since, 0);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].4.contains("PeerRejected"), "{failures:?}");
        assert_eq!(net.opened(since, 0, 1), []);
        assert_eq!(net.closed(since, 0, 1), []);
        net.exchange(1, &[0, 1]).await;
    });
}

/// Returns two nodes with a V0 link, of which node 0 has registered set 1, which gives both
/// nodes V1, so only the V1 pair ranks ahead of the link. Node 0 names node 1 as secondary, so
/// only node 1 dials. Returns the nodes, set 1, and the log position once they linked.
async fn v0_link_with_v1_ahead(context: &deterministic::Context) -> (Net, Set, usize) {
    let mut net = Net::new(context, 2, 4);
    net.start_all();
    let older = set(0, Kind::V0, &[(0, 0), (1, 0)]);
    let newer = set(1, Kind::V1, &[(0, 0), (1, 0)]);
    net.register(0, &older, &[1]);
    net.register(1, &older, &[]);
    net.link(&pair(Kind::V0, (0, 0), (1, 0))).await;
    let linked = net.mark();
    net.register(0, &newer, &[1]);
    context.sleep(COOLDOWN * 2).await;
    (net, newer, linked)
}

/// Checks that a dial from outside the network authenticates when the listener admits its
/// pair, so a refusal the other tests see is about the pair that was dialed. Node 0 holds a V0
/// link with node 1 and admits only the V1 pair. A V1 dial with node 1's handshake completes,
/// and node 0 opens the connection under the V1 pair.
#[test_traced]
fn external_dial_under_the_admitted_pair_authenticates() {
    run(|context| async move {
        let (net, _, _) = v0_link_with_v1_ahead(&context).await;
        let new = pair(Kind::V1, (0, 0), (1, 0));

        // Node 0 answers the V1 dial with the V1 pair, and the handshake completes.
        let since = net.mark();
        let v1 = Kind::V1.suite(0, 0);
        net.probe(1, 0, v1.clone(), v1.clone())
            .await
            .expect("a dial under the admitted pair must authenticate");
        assert_eq!(
            net.answers(since, 0, 1),
            [Admission::new(vec![(v1.clone(), Some(v1))])]
        );
        assert_eq!(net.failures(since, 0), []);
        net.wait("node 0 must open the connection under the V1 pair", |net| {
            net.opened(since, 0, 1)
                .iter()
                .any(|link| node(&link.local) == 0 && new.runs(link))
        })
        .await;
    });
}

/// Checks that a listener decides on a legacy dial before it sends the SynAck. Node 0 holds a V0
/// link with node 1 and registers set 1, which gives both nodes V1, so only the V1 pair ranks ahead
/// of the link. A redundant V0 dial of node 1 is refused with no SynAck and the link stays. Once
/// node 1 registers set 1 the link moves to V1 once.
#[test_traced]
fn redundant_legacy_dial_is_refused_before_the_synack() {
    run(|context| async move {
        let (mut net, newer, linked) = v0_link_with_v1_ahead(&context).await;
        let (old, new) = (
            pair(Kind::V0, (0, 0), (1, 0)),
            pair(Kind::V1, (0, 0), (1, 0)),
        );

        // A V0 dial of node 1 is answered with the V1 pair alone. Node 0 fails to verify its Syn
        // under V1 and sends no SynAck.
        let since = net.mark();
        let v0 = Kind::V0.suite(0, 0);
        let refused = net.probe(1, 0, v0.clone(), v0).await.unwrap_err();
        assert!(refused.contains("RecvFailed"), "{refused}");
        let v1 = Kind::V1.suite(0, 0);
        assert_eq!(
            net.answers(since, 0, 1),
            [Admission::new(vec![(v1.clone(), Some(v1))])]
        );
        let failures = net.failures(since, 0);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].4.contains("InvalidSignature"), "{failures:?}");
        assert_eq!(net.opened(since, 0, 1), []);
        assert_eq!(net.closed(linked, 0, 1), []);
        net.exchange(0, &[0, 1]).await;

        // Node 1 registers set 1 and the link moves once.
        let since = net.mark();
        net.register(1, &newer, &[]);
        net.moved(since, &old, &new).await;
        net.quiet(0, 1).await;
    });
}

/// Checks that a node keeps moving a link to its new key after its old key left its tracked sets.
/// Each node tracks two sets:
///
/// ```text
///   set   0    1
///   0     k0   k0      linked under (k0, k0)
///   1     k1   k0
///   2     k1   k0      node 0 evicts set 0, the last that registers its k0
/// ```
///
/// Node 1 tracks set 0 alone at first and refuses node 0's dials under (k1, k0). The link stays.
/// Once node 1 registers set 1 the link moves once. Only node 0 dials.
#[test_traced]
fn link_moves_to_a_new_own_key_after_the_old_one_left_the_tracked_sets() {
    run(|context| async move {
        let mut net = Net::new(&context, 2, 2);
        net.start_all();
        let (old, new) = (pair(BYTE, (0, 0), (1, 0)), pair(BYTE, (0, 1), (1, 0)));
        net.track_one_way(&set(0, BYTE, &[(0, 0), (1, 0)]));
        net.link(&old).await;

        // Node 0 registers sets 1 and 2 and evicts set 0. It keeps dialing (k1, k0).
        let since = net.mark();
        net.register(0, &set(1, BYTE, &[(0, 1), (1, 0)]), &[]);
        net.register(0, &set(2, BYTE, &[(0, 1), (1, 0)]), &[]);
        context.sleep(QUIET).await;
        let dials = net.dials(since, 0, 1);
        assert!(
            dials.len() >= 10,
            "node 0 must keep dialing: {}",
            dials.len()
        );
        assert!(
            dials
                .iter()
                .all(|(suite, own)| new.dialed(0, 1, suite, own))
        );
        assert_eq!(net.closed(since, 0, 1), []);
        net.exchange(1, &[0, 1]).await;

        // Node 1 registers set 1 and the link moves once.
        let since = net.mark();
        net.register(1, &set(1, BYTE, &[(0, 1), (1, 0)]), &[0]);
        net.moved(since, &old, &new).await;
        net.quiet(0, 1).await;
        assert_eq!(net.dials(0, 1, 0), [], "node 1 never dials");
    });
}

/// Checks that a link whose pair left the dial order ranks last and moves:
///
/// ```text
///   set   0    1
///   10    k0   k0
///   11    k1   -       linked under (k1, k0)
///   12    -    k1      order (k1, k1), (k0, k0): the link moves to (k1, k1)
/// ```
///
/// Only node 0 dials.
#[test_traced]
fn a_live_pair_that_left_the_dial_order_ranks_last() {
    run(|context| async move {
        let mut net = Net::new(&context, 2, 4);
        net.start_all();
        net.track_one_way(&set(10, BYTE, &[(0, 0), (1, 0)]));
        net.track_one_way(&set(11, BYTE, &[(0, 1)]));
        let (old, new) = (pair(BYTE, (0, 1), (1, 0)), pair(BYTE, (0, 1), (1, 1)));
        net.link(&old).await;

        let since = net.mark();
        net.track_one_way(&set(12, BYTE, &[(1, 1)]));
        net.moved(since, &old, &new).await;
        net.exchange(1, &[0, 1]).await;
        net.quiet(0, 1).await;
    });
}

/// Checks that claims with the name of a node behind do not stop a node ahead from falling back to
/// it. Node 1 is behind: it tracks set 0 alone and names node 0 as secondary, so it never dials
/// node 0. Node 0 tracks sets 0 and 1. While each of node 0's first two dials waits before its
/// handshake, a claim with node 1's name reaches node 0's listener from an address peer sets
/// register (every node runs on 127.0.0.1). Node 0's bouncer admits nothing for it, and the claim
/// changes nothing: the first dial, under the new pair, is refused, and the second, under the old
/// pair, connects. Once node 1 registers set 1 the link moves once.
async fn claims_do_not_stop_the_fallback(context: deterministic::Context, change: Change) {
    let mut net = Net::new(&context, 2, 4);
    net.start_all();
    let ([older, newer], [old, new]) = change.sets();

    // Node 1 tracks set 0 with node 0 as secondary. Node 0 tracks both sets and dials, and its
    // first two dials wait before their handshake.
    let gates = [net.hold(0, 1), net.hold(0, 1)];
    net.register(1, &older, &[0]);
    net.register(0, &older, &[]);
    net.register(0, &newer, &[]);

    // While each dial waits, a claim with node 1's name reaches node 0, which admits nothing.
    for (attempt, gate) in gates.into_iter().enumerate() {
        net.dialed(0, 0, 1, attempt + 1).await;
        let since = net.mark();
        let refused = net
            .probe(1, 0, old.suite(0), old.suite(1))
            .await
            .unwrap_err();
        assert!(refused.contains("RecvFailed"), "{refused}");
        assert_eq!(net.answers(since, 0, 1), [Admission::new(Vec::new())]);
        let failures = net.failures(since, 0);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].4.contains("PeerRejected"), "{failures:?}");
        gate.store(true, Ordering::Release);
    }

    // The first dial ran under the new pair and the second under the old pair, which connected.
    net.link(&old).await;
    net.exchange(0, &[0, 1]).await;
    let dials = net.dials(0, 0, 1);
    assert!(new.dialed(0, 1, &dials[0].0, &dials[0].1), "{dials:?}");
    assert!(old.dialed(0, 1, &dials[1].0, &dials[1].1), "{dials:?}");

    // Node 1 registers set 1. Node 0 moves the link once. Node 1 never dialed node 0.
    let since = net.mark();
    net.register(1, &newer, &[0]);
    net.moved(since, &old, &new).await;
    net.quiet(0, 1).await;
    assert_eq!(net.dials(0, 1, 0), [], "node 1 must never dial node 0");
}

#[test_traced]
fn claims_do_not_stop_the_fallback_across_a_key_change() {
    run(|context| claims_do_not_stop_the_fallback(context, Change::Key));
}

#[test_traced]
fn claims_do_not_stop_the_fallback_across_an_entry_change() {
    run(|context| claims_do_not_stop_the_fallback(context, Change::Entry));
}

/// Checks that a replacement is judged once at each end. Nodes 0 and 1 link under (k0, k0), and
/// set 1 gives both k1. Node 0's replacement dial under (k1, k1) waits before its handshake while
/// node 0 registers set 2, which gives both k0 again:
///
/// ```text
///   set   0    1
///   0     k0   k0      linked under (k0, k0)
///   1     k1   k1      node 0 dials (k1, k1), and its handshake waits
///   2     k0   k0      node 0 registers it, then the handshake runs
/// ```
///
/// Node 0 judged the dial when it reserved it and node 1 before it answered, so both install
/// (k1, k1) and close (k0, k0), each only after its new connection opened. Node 0 then prefers
/// (k0, k0) and dials it, and node 1, which tracks sets 0 and 1, refuses each dial: the link stays.
/// Once node 1 registers set 2, one replacement returns the link to (k0, k0). Only node 0 dials.
#[test_traced]
fn replacement_in_flight_when_a_set_restores_the_old_pair_is_installed_at_both_ends() {
    run(|context| async move {
        let mut net = Net::new(&context, 2, 4);
        net.start_all();
        let sets = [
            set(0, BYTE, &[(0, 0), (1, 0)]),
            set(1, BYTE, &[(0, 1), (1, 1)]),
            set(2, BYTE, &[(0, 0), (1, 0)]),
        ];
        let (old, new) = (pair(BYTE, (0, 0), (1, 0)), pair(BYTE, (0, 1), (1, 1)));
        net.track_one_way(&sets[0]);
        net.link(&old).await;

        // Node 1 registers set 1, then node 0. Node 0's replacement dial waits.
        let since = net.mark();
        let gate = net.hold(0, 1);
        net.register(1, &sets[1], &[0]);
        net.register(0, &sets[1], &[]);
        let dials = net.dialed(since, 0, 1, 1).await;
        assert!(new.dialed(0, 1, &dials[0].0, &dials[0].1), "{dials:?}");

        // Node 0 registers set 2, then the handshake runs. Both ends install the replacement.
        net.register(0, &sets[2], &[]);
        context.sleep(Duration::from_millis(100)).await;
        gate.store(true, Ordering::Release);
        net.moved(since, &old, &new).await;

        // Node 0 dials (k0, k0), and node 1 refuses each dial. The link stays.
        let refused = net.mark();
        net.dialed(refused, 0, 1, 2).await;
        net.exchange(1, &[0, 1]).await;
        assert!(
            net.dials(refused, 0, 1)
                .iter()
                .all(|(suite, own)| old.dialed(0, 1, suite, own))
        );
        assert_eq!(net.opened(refused, 0, 1), []);
        assert_eq!(net.closed(refused, 0, 1), []);

        // Node 1 registers set 2, and one replacement returns the link to (k0, k0).
        let since = net.mark();
        net.register(1, &sets[2], &[0]);
        net.moved(since, &new, &old).await;
        net.quiet(0, 1).await;
        assert_eq!(net.dials(0, 1, 0), [], "node 1 must never dial node 0");
    });
}

/// Checks two nodes whose newest entries differ and whose first dials cross:
///
/// ```text
///   set   0    1
///   10    k0   k0      entry 7
///   11    k1   -       entry 8
///   12    -    k1      entry 9
/// ```
///
/// Each node first dials the other's key of its newest entry, which the other refuses. Both first
/// dials wait until both started, so they cross. Each failed dial moves its node to the next pair,
/// so a second dial that starts before the nodes link runs under the pair of set 10. The nodes
/// link under it, and no connection closes for a long time: each refuses the other's dials under
/// its newest key before the Syn.
#[test_traced]
fn crossed_dials_of_nodes_whose_newest_entries_differ_link_and_stay_linked() {
    run(|context| async move {
        let mut net = Net::new(&context, 2, 4);
        net.start_all();
        let (seven, eight, nine) = (Kind::Named(7), Kind::Named(8), Kind::Named(9));
        let gates = [net.hold(0, 1), net.hold(1, 0)];
        net.track(&set(10, seven, &[(0, 0), (1, 0)]));
        net.track(&set(11, eight, &[(0, 1)]));
        net.track(&set(12, nine, &[(1, 1)]));

        // Both first dials wait until both started, then run at once.
        net.dialed(0, 0, 1, 1).await;
        net.dialed(0, 1, 0, 1).await;
        for gate in gates {
            gate.store(true, Ordering::Release);
        }
        let shared = pair(seven, (0, 0), (1, 0));
        net.link(&shared).await;
        let linked = net.mark();

        // Each first dial ran under the other's newest key. A second dial before the link ran
        // under the pair of set 10.
        for (local, peer, newest) in [(0, 1, nine.suite(1, 1)), (1, 0, eight.suite(0, 1))] {
            let dials = net.dials(0, local, peer);
            assert_eq!(dials[0].0, newest, "{dials:?}");
            if let Some((suite, own)) = net.before_link(local, peer).get(1) {
                assert!(shared.dialed(local, peer, suite, own), "{}", net.trace(0));
            }
        }

        // The link stays, and every connection ran under the pair of set 10.
        context.sleep(QUIET * 3).await;
        net.exchange(0, &[0, 1]).await;
        assert!(net.linked(&shared));
        assert_eq!(net.closed(linked, 0, 1), []);
        assert_eq!(net.opened(linked, 0, 1), []);
        assert!(net.opened(0, 0, 1).iter().all(|link| shared.runs(link)));
    });
}

/// Checks that two nodes whose dials cross again and again from no link settle on the preferred
/// pair. Sets 0 to 2 give each node a new key, and both nodes dial. Their first two dials wait
/// until both started, so they cross. A failed dial moves to the next pair: a first dial runs
/// under (k2, k2), and a second that starts before the nodes link runs under (k1, k1). The nodes
/// then link under the preferred pair, at once or through a replacement of an older pair, and stop
/// dialing.
#[test_traced]
fn nodes_whose_dials_cross_settle_on_the_preferred_pair() {
    run(|context| async move {
        let mut net = Net::new(&context, 2, 4);
        net.start_all();
        let pairs = [0, 1, 2].map(|key| pair(BYTE, (0, key), (1, key)));
        let rounds = [
            [net.hold(0, 1), net.hold(1, 0)],
            [net.hold(0, 1), net.hold(1, 0)],
        ];
        for key in 0..3 {
            net.track(&set(key as u64, BYTE, &[(0, key), (1, key)]));
        }

        // Each round of dials waits until both nodes started theirs, or a connection opened,
        // then runs at once.
        for (round, gates) in rounds.into_iter().enumerate() {
            net.wait("both nodes must dial or link", |net| {
                !net.opened(0, 0, 1).is_empty()
                    || (net.dials(0, 0, 1).len() > round && net.dials(0, 1, 0).len() > round)
            })
            .await;
            for gate in gates {
                gate.store(true, Ordering::Release);
            }
        }

        // Each node dialed the preferred pair first, and the next pair second if it dialed
        // again before the link.
        for (local, peer) in [(0, 1), (1, 0)] {
            let dials = net.before_link(local, peer);
            assert!(
                pairs[2].dialed(local, peer, &dials[0].0, &dials[0].1),
                "{dials:?}"
            );
            if let Some((suite, own)) = dials.get(1) {
                assert!(pairs[1].dialed(local, peer, suite, own), "{}", net.trace(0));
            }
        }

        // The nodes link under the preferred pair and stop dialing. Every connection ran under
        // one of the three pairs.
        net.link(&pairs[2]).await;
        net.quiet(0, 1).await;
        net.exchange(0, &[0, 1]).await;
        assert!(
            net.opened(0, 0, 1)
                .iter()
                .all(|link| pairs.iter().any(|pair| pair.runs(link)))
        );
    });
}
