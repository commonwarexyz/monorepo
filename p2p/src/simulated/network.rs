//! Implementation of a simulated p2p network.

use super::{
    Error,
    ingress::{self, Oracle},
    metrics,
    transmitter::{self, Completion},
};
use crate::{
    Channel, Message as NetworkMessage, PeerSetSubscription, PeerSetUpdate, Recipients, SendError,
    TrackedPeers,
    sizing::{max_retained_peers, peer_set_size},
    utils::{
        PeerSetsAtIndex as PeerSetsAtIndexBase,
        limited::{Connected, LimitedSender},
    },
};
use commonware_actor::{Feedback, Unreliable};
use commonware_codec::{DecodeExt, FixedSize};
use commonware_macros::select_loop;
use commonware_runtime::{
    Clock, ContextCell, Handle, IoBuf, IoBufs, Listener as _, Metrics, Network as RNetwork, Quota,
    Spawner, spawn_cell,
    telemetry::metrics::{CounterFamily, MetricsExt as _},
};
use commonware_stream::utils::codec::{recv_frame, send_frame};
use commonware_utils::{
    Array, NZUsize, Probability, TryCollect,
    channel::{fallible::FallibleExt, mpsc, oneshot, ring},
    ordered::Set,
};
use either::Either;
use futures::future;
use rand::Rng;
use rand_distr::{Distribution, Normal};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    fmt::Debug,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};
use tracing::{debug, error, trace, warn};

/// Primary and secondary [`Set`] at one peer set index.
type PeerSetsAtIndex<N> = PeerSetsAtIndexBase<Set<N>, Set<N>>;

/// Task type representing a message to be sent within the network.
type Task<N> = (Channel, N, Recipients<N>, IoBuf);

/// Overhead from prepending a channel identifier to an application payload.
const MAX_PAYLOAD_OVERHEAD: u32 = Channel::SIZE as u32;

/// Maximum supported application payload size.
pub const MAX_SIZE: u32 = u32::MAX - MAX_PAYLOAD_OVERHEAD;

struct RegistrationGuard {
    active: Arc<AtomicBool>,
}

impl Drop for RegistrationGuard {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
    }
}

/// Target for a message in a split receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum SplitTarget {
    None,
    Primary,
    Secondary,
    Both,
}

/// Origin of a message in a split sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum SplitOrigin {
    Primary,
    Secondary,
}

/// A function that forwards messages from [SplitOrigin] to [Recipients].
pub trait SplitForwarder<N: Array>:
    Fn(SplitOrigin, &Recipients<N>, &IoBuf) -> Option<Recipients<N>> + Send + Sync + Clone + 'static
{
}

impl<N: Array, F> SplitForwarder<N> for F where
    F: Fn(SplitOrigin, &Recipients<N>, &IoBuf) -> Option<Recipients<N>>
        + Send
        + Sync
        + Clone
        + 'static
{
}

/// A function that routes incoming [NetworkMessage]s to a [SplitTarget].
pub trait SplitRouter<N: Array>:
    Fn(&NetworkMessage<N>) -> SplitTarget + Send + Sync + 'static
{
}

impl<N: Array, F> SplitRouter<N> for F where
    F: Fn(&NetworkMessage<N>) -> SplitTarget + Send + Sync + 'static
{
}

/// Reference counts for how many tracked peer sets list a peer as primary vs secondary.
#[derive(Clone, Copy, Default)]
struct PeerRefCounts {
    primary: usize,
    secondary: usize,
}

/// The most recent peer sets tracked by one peer, or through the network-wide manager.
struct Tracker<N: Array> {
    // Primary and secondary peer sets indexed by peer set ID.
    sets: BTreeMap<u64, PeerSetsAtIndex<N>>,

    // Per-peer reference counts across tracked peer sets (entry removed when both are zero).
    counts: BTreeMap<N, PeerRefCounts>,

    // Subscribers to peer set updates (used by `Provider::subscribe`).
    subscribers: Vec<mpsc::UnboundedSender<PeerSetUpdate<N>>>,
}

impl<N: Array> Tracker<N> {
    /// Returns a tracker with no peer sets and no subscribers.
    const fn new() -> Self {
        Self {
            sets: BTreeMap::new(),
            counts: BTreeMap::new(),
            subscribers: Vec::new(),
        }
    }

    /// Returns a tracker that starts with the same peer sets and has no subscribers.
    fn fork(&self) -> Self {
        Self {
            sets: self.sets.clone(),
            counts: self.counts.clone(),
            subscribers: Vec::new(),
        }
    }

    /// Returns whether any tracked peer set lists `peer`.
    fn contains(&self, peer: &N) -> bool {
        self.counts.contains_key(peer)
    }

    /// Peers listed by any tracked peer set, in key order.
    fn peers(&self) -> impl Iterator<Item = &N> {
        self.counts.keys()
    }

    /// Returns the primary and secondary peers tracked at `id`.
    fn peer_set(&self, id: u64) -> Option<TrackedPeers<Set<N>>> {
        self.sets
            .get(&id)
            .map(|e| TrackedPeers::new(e.primary.clone(), e.secondary.clone()))
    }

    /// Returns whether `id` is newer than every tracked peer set.
    fn accepts(&self, id: u64) -> bool {
        self.sets
            .last_key_value()
            .is_none_or(|(newest, _)| id > *newest)
    }

    /// Track `peers` at an accepted `id`, evicting the oldest sets beyond `limit`, and send the
    /// update to every subscriber.
    fn track(&mut self, id: u64, peers: TrackedPeers<Set<N>>, limit: NonZeroUsize) {
        let TrackedPeers { primary, secondary } = peers;

        // Track primary peers.
        for name in primary.iter() {
            self.counts.entry(name.clone()).or_default().primary += 1;
        }

        // Track secondary peers, treating overlaps as primary.
        let secondary = Set::from_iter_dedup(
            secondary
                .iter()
                .filter(|s| primary.position(s).is_none())
                .cloned(),
        );
        for name in secondary.iter() {
            self.counts.entry(name.clone()).or_default().secondary += 1;
        }
        self.sets.insert(id, PeerSetsAtIndex { primary, secondary });

        // Remove oldest tracked peer sets if we exceed the limit.
        while self.sets.len() > limit.get() {
            let (removed_index, sets) = self.sets.pop_first().unwrap();
            debug!(index = removed_index, "removed oldest tracked peer sets");

            for name in sets.primary.iter() {
                let counts = self
                    .counts
                    .get_mut(name)
                    .expect("reference map out of sync with peer sets");
                counts.primary = counts
                    .primary
                    .checked_sub(1)
                    .expect("reference count underflow");
                if counts.primary == 0 && counts.secondary == 0 {
                    self.counts.remove(name);
                    debug!(?name, "removed peer no longer in any tracked peer set");
                }
            }

            for name in sets.secondary.iter() {
                let counts = self
                    .counts
                    .get_mut(name)
                    .expect("reference map out of sync with peer sets");
                counts.secondary = counts
                    .secondary
                    .checked_sub(1)
                    .expect("reference count underflow");
                if counts.primary == 0 && counts.secondary == 0 {
                    self.counts.remove(name);
                    debug!(?name, "removed peer no longer in any tracked peer set");
                }
            }
        }

        // Notify subscribers, dropping those that have gone away.
        let update = self
            .latest_update()
            .expect("tracked peer set must be present");
        self.subscribers
            .retain(|subscriber| subscriber.send_lossy(update.clone()));
    }

    /// Primary and secondary peers across all tracked peer sets (reference-counted union).
    ///
    /// Primary wins over secondary for the same peer name: `secondary` includes only peers whose
    /// only role across tracked sets is secondary (same as [`crate::Provider::subscribe`] for [`PeerSetUpdate::all`]).
    fn aggregate_peer_membership(&self) -> TrackedPeers<Set<N>> {
        let primary = self
            .counts
            .iter()
            .filter(|(_, c)| c.primary > 0)
            .map(|(k, _)| k.clone())
            .try_collect()
            .expect("BTreeMap keys are unique");
        let secondary = Set::from_iter_dedup(
            self.counts
                .iter()
                .filter(|(_, c)| c.secondary > 0 && c.primary == 0)
                .map(|(k, _)| k.clone()),
        );
        TrackedPeers::new(primary, secondary)
    }

    /// Returns a [`PeerSetUpdate`] for the latest peer set (by id), if any.
    fn latest_update(&self) -> Option<PeerSetUpdate<N>> {
        let (index, entry) = self.sets.last_key_value()?;
        Some(PeerSetUpdate {
            index: *index,
            latest: TrackedPeers::new(entry.primary.clone(), entry.secondary.clone()),
            all: self.aggregate_peer_membership(),
        })
    }

    /// Subscribe to peer set updates, starting with the latest peer set.
    fn subscribe(&mut self) -> PeerSetSubscription<N> {
        let (sender, receiver) = mpsc::unbounded_channel();
        if let Some(update) = self.latest_update() {
            sender.send_lossy(update);
        }
        self.subscribers.push(sender);
        receiver
    }
}

/// Configuration for the simulated network.
pub struct Config {
    /// Maximum size allowed for an application payload provided to a sender.
    ///
    /// The largest supported value is [`MAX_SIZE`].
    ///
    /// Providing a larger payload panics. Exchanged messages are larger due to framing overhead.
    pub max_size: u32,

    /// Maximum number of distinct identities at one peer-set index.
    ///
    /// A peer listed as both primary and secondary counts once. A peer that tracks a set through
    /// its own manager counts itself. The simulator panics if a set goes over the limit.
    pub max_peers_per_set: NonZeroUsize,

    /// True if peers should disconnect upon being blocked. While production networking would
    /// typically disconnect, for testing purposes it may be useful to keep peers connected,
    /// allowing byzantine actors the ability to continue sending messages.
    pub disconnect_on_block: bool,

    /// The maximum number of peer sets each peer tracks (`tracked_peer_sets`). When a peer tracks
    /// a new peer set and this limit is exceeded, its oldest peer set is removed. Messages between
    /// peers that do not each track the other are dropped.
    pub tracked_peer_sets: NonZeroUsize,
}

/// Implementation of a simulated network.
pub struct Network<E: RNetwork + Spawner + Rng + Clock + Metrics, N: Array> {
    context: ContextCell<E>,

    // Maximum size of an application payload.
    max_size: u32,

    // Maximum size of an internal message containing a channel identifier and payload.
    max_frame_size: u32,

    // Maximum number of distinct identities in one peer set.
    max_peers_per_set: usize,

    // True if peers should disconnect upon being blocked.
    // While production networking would typically disconnect, for testing purposes it may be useful
    // to keep peers connected, allowing byzantine actors the ability to continue sending messages.
    disconnect_on_block: bool,

    // Next socket address to assign to a new peer
    // Incremented for each new peer
    next_addr: SocketAddr,

    // Channel to receive messages from the oracle and peer sources.
    ingress: mpsc::UnboundedReceiver<ingress::Message<N, E>>,

    // Sender for peer sources to subscribe through the main ingress path.
    ingress_sender: mpsc::UnboundedSender<ingress::Message<N, E>>,

    // A map from a pair of peer names (from, to) to a link between the two peers
    links: HashMap<(N, N), Link>,

    // A map from a peer name to a peer
    peers: BTreeMap<N, Peer<N>>,

    // Peer sets tracked through the network-wide manager. A new peer starts with a copy.
    network_tracker: Tracker<N>,

    // Maximum number of peer sets each tracker keeps.
    tracked_peer_sets: NonZeroUsize,

    // Identities the tracked peer sets may hold at once.
    max_retained_peers: NonZeroUsize,

    // A map of peers blocking each other
    blocks: BTreeSet<(N, N)>,

    // State of the transmitter
    transmitter: transmitter::State<N>,

    // Subscribers to the connectable peer list (used by PeerSource for LimitedSender)
    peer_subscribers: Vec<(N, ring::Sender<Vec<N>>)>,

    // Subscribers to the set of peers a given peer blocks (used by `Blocker::blocked`).
    blocked_subscribers: Vec<(N, ring::Sender<Set<N>>)>,

    // Metrics for received and sent messages
    received_messages: CounterFamily<metrics::Message>,
    sent_messages: CounterFamily<metrics::Message>,
}

impl<E: RNetwork + Spawner + Rng + Clock + Metrics, N: Array> Network<E, N> {
    /// Create a new simulated network with a given runtime and configuration.
    ///
    /// Returns a tuple containing the network instance and the oracle that can
    /// be used to modify the state of the network during context.
    ///
    /// # Panics
    ///
    /// Panics if [`Config::max_size`] exceeds [`MAX_SIZE`].
    pub fn new(mut context: E, cfg: Config) -> (Self, Oracle<N, E>) {
        let (oracle_mailbox, oracle_receiver) = mpsc::unbounded_channel();
        let sent_messages = context.family("messages_sent", "messages sent");
        let received_messages = context.family("messages_received", "messages received");
        let max_frame_size = cfg
            .max_size
            .checked_add(MAX_PAYLOAD_OVERHEAD)
            .expect("maximum frame size overflow");
        // Start with a pseudo-random IP address to assign sockets to for new peers
        let next_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from_bits(context.next_u32())), 0);

        (
            Self {
                context: ContextCell::new(context),
                max_size: cfg.max_size,
                max_frame_size,
                max_peers_per_set: cfg.max_peers_per_set.get(),
                disconnect_on_block: cfg.disconnect_on_block,
                tracked_peer_sets: cfg.tracked_peer_sets,
                max_retained_peers: max_retained_peers(
                    cfg.max_peers_per_set,
                    cfg.tracked_peer_sets,
                    0,
                ),
                next_addr,
                ingress: oracle_receiver,
                ingress_sender: oracle_mailbox.clone(),
                links: HashMap::new(),
                peers: BTreeMap::new(),
                network_tracker: Tracker::new(),
                blocks: BTreeSet::new(),
                transmitter: transmitter::State::new(),
                peer_subscribers: Vec::new(),
                blocked_subscribers: Vec::new(),
                received_messages,
                sent_messages,
            },
            Oracle::new(oracle_mailbox),
        )
    }

    /// Create a new simulated network with an initial primary peer set.
    ///
    /// This is a convenience for test setups that would otherwise call
    /// [`crate::Manager::track`] immediately after construction.
    pub async fn new_with_peers<I>(context: E, cfg: Config, peers: I) -> (Self, Oracle<N, E>)
    where
        I: IntoIterator<Item = N>,
    {
        Self::new_with_split_peers(context, cfg, peers, std::iter::empty()).await
    }

    /// Create a new simulated network with primary and secondary peers split into two sets.
    ///
    /// Peers are tracked at peer set ID `0` as [`TrackedPeers`], matching the most common test
    /// setup.
    pub async fn new_with_split_peers<I, J>(
        context: E,
        cfg: Config,
        primary: I,
        secondary: J,
    ) -> (Self, Oracle<N, E>)
    where
        I: IntoIterator<Item = N>,
        J: IntoIterator<Item = N>,
    {
        let (mut network, oracle) = Self::new(context, cfg);
        network
            .register_tracked_peer_set(
                None,
                0,
                TrackedPeers::new(
                    Set::from_iter_dedup(primary),
                    Set::from_iter_dedup(secondary),
                ),
            )
            .await;
        (network, oracle)
    }

    /// Track `peers` at `id` for `owner` alone, or through the network-wide manager when there is
    /// no owner. A network-wide set also reaches every peer whose sets are all older than `id`.
    ///
    /// Returns whether the set was tracked. A set is rejected unless `id` is newer than every set
    /// already tracked for `owner`, or through the network-wide manager when there is no owner.
    async fn register_tracked_peer_set(
        &mut self,
        owner: Option<&N>,
        id: u64,
        peers: TrackedPeers<Set<N>>,
    ) -> bool {
        // Reject an id that is not newer than every set already tracked.
        if !self.tracker_mut(owner).await.accepts(id) {
            return false;
        }

        // Validate the peer set and create its peers.
        self.assert_peer_set_size(owner, &peers);
        for name in peers.primary.iter().chain(peers.secondary.iter()) {
            self.ensure_peer_exists(name).await;
        }

        // Track the set for its owner. Without an owner, track it through the network-wide
        // manager and for every peer whose sets are all older than `id`.
        let limit = self.tracked_peer_sets;
        if owner.is_none() {
            for peer in self.peers.values_mut() {
                if peer.tracker.accepts(id) {
                    peer.tracker.track(id, peers.clone(), limit);
                }
            }
        }
        self.tracker_mut(owner).await.track(id, peers, limit);
        true
    }

    /// The tracker of `owner`, or of the network-wide manager when there is no owner. Creates
    /// `owner` if it does not exist.
    async fn tracker_mut(&mut self, owner: Option<&N>) -> &mut Tracker<N> {
        let Some(owner) = owner else {
            return &mut self.network_tracker;
        };
        self.ensure_peer_exists(owner).await;
        &mut self
            .peers
            .get_mut(owner)
            .expect("peer must exist after it is ensured")
            .tracker
    }

    /// Returns whether `peer` tracks `other`.
    fn tracks(&self, peer: &N, other: &N) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|peer| peer.tracker.contains(other))
    }

    /// Returns whether `origin` and `recipient` each track the other, as an authenticated network
    /// requires to keep a connection.
    fn is_connectable(&self, origin: &N, recipient: &N) -> bool {
        self.tracks(origin, recipient) && self.tracks(recipient, origin)
    }

    /// Enforces the configured maximum over one peer set, counting `owner` when the set omits it,
    /// as an authenticated network counts its local identity.
    fn assert_peer_set_size(&self, owner: Option<&N>, peers: &TrackedPeers<Set<N>>) {
        let peer_count = peer_set_size(peers.primary.iter(), peers.secondary.iter(), owner);
        assert!(
            peer_count <= self.max_peers_per_set,
            "peer set too large: {peer_count} > {}",
            self.max_peers_per_set
        );
    }

    /// Returns (and increments) the next available socket address.
    ///
    /// The port number is incremented for each call, and the IP address is incremented if the port
    /// number overflows.
    fn get_next_socket(&mut self) -> SocketAddr {
        let result = self.next_addr;

        // Increment the port number, or the IP address if the port number overflows.
        // Allows the ip address to overflow (wrapping).
        match self.next_addr.port().checked_add(1) {
            Some(port) => {
                self.next_addr.set_port(port);
            }
            None => {
                let ip = match self.next_addr.ip() {
                    IpAddr::V4(ipv4) => ipv4,
                    _ => unreachable!(),
                };
                let next_ip = Ipv4Addr::to_bits(ip).wrapping_add(1);
                self.next_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from_bits(next_ip)), 0);
            }
        }

        result
    }

    /// Handle an ingress message.
    ///
    /// This method is called when a message is received from the oracle.
    async fn handle_ingress(&mut self, message: ingress::Message<N, E>) {
        // It is important to ensure that no failed receipt of a message will cause us to exit.
        // This could happen if the caller drops the `Oracle` after updating the network topology.
        // Thus, we create a helper function to send the result to the oracle and log any errors.
        fn send_result<T: std::fmt::Debug>(
            result: oneshot::Sender<Result<T, Error>>,
            value: Result<T, Error>,
        ) {
            let success = value.is_ok();
            if let Err(e) = result.send(value) {
                error!(?e, "failed to send result to oracle (ok = {})", success);
            }
        }

        match message {
            ingress::Message::Send {
                channel,
                origin,
                recipients,
                message,
                ..
            } => {
                self.handle_task((channel, origin, recipients, message));
            }
            ingress::Message::Track { owner, id, peers } => {
                // Broadcast updated tracked membership to SubscribePeers subscribers.
                if self
                    .register_tracked_peer_set(owner.as_ref(), id, peers)
                    .await
                {
                    self.broadcast_peer_list();
                }
            }
            ingress::Message::ResetPeerSets { owner } => {
                // Dropping the peer's tracker ends its subscriptions. Broadcast updated tracked
                // membership to SubscribePeers subscribers.
                *self.tracker_mut(Some(&owner)).await = Tracker::new();
                self.broadcast_peer_list();
            }
            ingress::Message::Register {
                channel,
                name,
                quota,
                result,
            } => {
                // If peer does not exist, then create it.
                self.ensure_peer_exists(&name).await;

                // Report the capacity an authenticated network would give this channel.
                let capacity = self
                    .max_retained_peers
                    .get()
                    .checked_mul(quota.burst_size().get() as usize)
                    .and_then(NonZeroUsize::new)
                    .expect("channel capacity must fit in usize");

                // Get clock for the rate limiter
                let clock = self
                    .context
                    .child("rate_limiter")
                    .with_attribute("channel", channel)
                    .with_attribute("peer", &name);

                // Create a sender that allows sending messages to the network for a certain channel
                let (sender, guard) = Sender::new(
                    name.clone(),
                    channel,
                    self.max_size,
                    self.ingress_sender.clone(),
                    self.connected_peers_for(&name),
                    clock,
                    quota,
                );

                // Create a receiver that allows receiving messages from the network for a certain channel
                let peer = self.peers.get_mut(&name).unwrap();
                let receiver = match peer.register(channel, guard).await {
                    Ok(receiver) => Receiver { receiver, capacity },
                    Err(err) => return send_result(result, Err(err)),
                };

                send_result(result, Ok((sender, receiver)))
            }
            ingress::Message::PeerSet {
                owner,
                id,
                response,
            } => {
                let _ = response.send(self.tracker_mut(owner.as_ref()).await.peer_set(id));
            }
            ingress::Message::Subscribe { owner, response } => {
                let _ = response.send(self.tracker_mut(owner.as_ref()).await.subscribe());
            }
            ingress::Message::SubscribePeers { exclude, sender } => {
                self.subscribe_connected(exclude, sender);
            }
            ingress::Message::LimitBandwidth {
                name,
                egress_cap,
                ingress_cap,
                result,
            } => {
                // If peer does not exist, then create it.
                self.ensure_peer_exists(&name).await;

                // Update bandwidth limits
                let now = self.context.current();
                let completions = self.transmitter.limit(now, &name, egress_cap, ingress_cap);
                self.process_completions(completions);

                // Notify the caller that the bandwidth update has been applied
                let _ = result.send(());
            }
            ingress::Message::AddLink {
                sender,
                receiver,
                sampler,
                success_rate,
                result,
            } => {
                // If sender or receiver does not exist, then create it.
                self.ensure_peer_exists(&sender).await;
                let receiver_socket = self.ensure_peer_exists(&receiver).await;

                // Require link to not already exist
                let key = (sender.clone(), receiver.clone());
                if self.links.contains_key(&key) {
                    return send_result(result, Err(Error::LinkExists));
                }

                let link = Link::new(
                    self.context.as_mut(),
                    sender,
                    receiver,
                    receiver_socket,
                    sampler,
                    success_rate,
                    self.max_frame_size,
                    self.received_messages.clone(),
                );
                self.links.insert(key, link);
                send_result(result, Ok(()))
            }
            ingress::Message::RemoveLink {
                sender,
                receiver,
                result,
            } => {
                match self.links.remove(&(sender, receiver)) {
                    Some(_) => (),
                    None => return send_result(result, Err(Error::LinkMissing)),
                }
                send_result(result, Ok(()))
            }
            ingress::Message::Block { from, to } => {
                if self.blocks.insert((from.clone(), to)) {
                    self.notify_blocked(&from);
                }
            }
            ingress::Message::Unblock { from, to, result } => {
                if self.blocks.remove(&(from.clone(), to)) {
                    self.notify_blocked(&from);
                }
                send_result(result, Ok(()));
            }
            ingress::Message::Blocked { result } => {
                send_result(result, Ok(self.blocks.iter().cloned().collect()))
            }
            ingress::Message::SubscribeBlocked { from, sender } => {
                if sender.send_lossy(self.blocked_by(&from)) {
                    self.blocked_subscribers.push((from, sender));
                }
            }
        }
    }

    /// Ensure a peer exists, creating it if necessary. A new peer starts with the peer sets
    /// tracked through the network-wide manager.
    ///
    /// Returns the socket address of the peer.
    async fn ensure_peer_exists(&mut self, name: &N) -> SocketAddr {
        if !self.peers.contains_key(name) {
            // Create peer
            let socket = self.get_next_socket();
            let peer = Peer::new(
                self.context.child("peer"),
                name.clone(),
                socket,
                self.max_frame_size,
                self.network_tracker.fork(),
            )
            .await;

            // Once ready, add to peers
            self.peers.insert(name.clone(), peer);

            socket
        } else {
            self.peers.get(name).unwrap().socket
        }
    }

    fn subscribe_connected(&mut self, exclude: N, sender: ring::Sender<Vec<N>>) {
        let peers = self.connected_peers_for(&exclude);
        if sender.send_lossy(peers) {
            self.peer_subscribers.push((exclude, sender));
        }
    }

    /// Returns the peers that `from` currently blocks.
    fn blocked_by(&self, from: &N) -> Set<N> {
        Set::from_iter_dedup(
            self.blocks
                .iter()
                .filter(|(blocker, _)| blocker == from)
                .map(|(_, blocked)| blocked.clone()),
        )
    }

    /// Send the set of peers `from` blocks to its blocked-set subscribers, dropping
    /// subscribers that have gone away.
    fn notify_blocked(&mut self, from: &N) {
        let blocked = self.blocked_by(from);
        self.blocked_subscribers.retain(|(subscriber, sender)| {
            subscriber != from || sender.send_lossy(blocked.clone())
        });
    }

    /// Broadcast updated peer list to all connected peer subscribers.
    ///
    /// This runs when tracked membership changes ([`ingress::Message::Track`] or
    /// [`ingress::Message::ResetPeerSets`]), not when peers are first discovered via register,
    /// links, or bandwidth limits.
    ///
    /// Subscribers whose receivers have been dropped are removed to prevent
    /// memory leaks.
    fn broadcast_peer_list(&mut self) {
        let mut subscribers = std::mem::take(&mut self.peer_subscribers);
        subscribers.retain(|(exclude, subscriber)| {
            subscriber.send_lossy(self.connected_peers_for(exclude))
        });
        self.peer_subscribers = subscribers;
    }

    /// Peers used when expanding [`Recipients::All`] for a sender.
    fn connected_peers_for(&self, sender: &N) -> Vec<N> {
        self.peers
            .get(sender)
            .into_iter()
            .flat_map(|peer| peer.tracker.peers())
            .filter(|peer| *peer != sender && self.tracks(peer, sender))
            .cloned()
            .collect()
    }

    /// Process completions from the transmitter.
    fn process_completions(&mut self, completions: Vec<Completion<N>>) {
        for completion in completions {
            // If there is no message to deliver, then skip
            let Some(deliver_at) = completion.deliver_at else {
                trace!(
                    origin = ?completion.origin,
                    recipient = ?completion.recipient,
                    "message dropped before delivery",
                );
                continue;
            };

            // Send message to link
            let key = (completion.origin.clone(), completion.recipient.clone());
            let Some(link) = self.links.get_mut(&key) else {
                // This can happen if the link is removed before the message is delivered
                trace!(
                    origin = ?completion.origin,
                    recipient = ?completion.recipient,
                    "missing link for completion",
                );
                continue;
            };
            if let Err(err) = link.send(completion.channel, completion.message, deliver_at) {
                error!(?err, "failed to send");
            }
        }
    }

    /// Handle a task.
    ///
    /// This method is called when a task is received from the sender, which can come from
    /// any peer in the network.
    fn handle_task(&mut self, task: Task<N>) {
        let (channel, origin, recipients, message) = task;

        // Collect recipients
        let recipients = match recipients {
            Recipients::All => self.connected_peers_for(&origin),
            Recipients::Some(keys) => keys,
            Recipients::One(key) => vec![key],
        };

        // Send to all recipients
        let now = self.context.current();
        for recipient in recipients {
            // Skip self
            if recipient == origin {
                trace!(?recipient, reason = "self", "dropping message");
                continue;
            }

            if !self.is_connectable(&origin, &recipient) {
                trace!(
                    ?origin,
                    ?recipient,
                    reason = "not tracked by both peers",
                    "dropping message"
                );
                continue;
            }

            // Determine if the sender or recipient has blocked the other
            let o_r = (origin.clone(), recipient.clone());
            let r_o = (recipient.clone(), origin.clone());
            if self.disconnect_on_block
                && (self.blocks.contains(&o_r) || self.blocks.contains(&r_o))
            {
                trace!(?origin, ?recipient, reason = "blocked", "dropping message");
                continue;
            }

            // Determine if there is a link between the origin and recipient
            let Some(link) = self.links.get_mut(&o_r) else {
                trace!(?origin, ?recipient, reason = "no link", "dropping message");
                continue;
            };

            // Note: Rate limiting is handled by the Sender before messages reach here.
            // The Sender filters recipients in Sender::try_send().

            // Record sent message as soon as we determine there is a link with recipient (approximates
            // having an open connection)
            self.sent_messages
                .get_or_create(&metrics::Message::new(&origin, &recipient, channel))
                .inc();

            // Sample latency
            let latency = Duration::from_millis(link.sampler.sample(self.context.as_mut()) as u64);

            // Determine if the message should be delivered
            let should_deliver = link.success_rate.sample(self.context.as_mut());

            // Enqueue message for delivery
            let completions = self.transmitter.enqueue(
                now,
                origin.clone(),
                recipient,
                channel,
                message.clone(),
                latency,
                should_deliver,
            );
            self.process_completions(completions);
        }
    }

    fn queue_task(
        high: &mut VecDeque<Task<N>>,
        low: &mut VecDeque<Task<N>>,
        task: Task<N>,
        priority: bool,
    ) {
        if priority {
            high.push_back(task);
        } else {
            low.push_back(task);
        }
    }

    fn handle_tasks(&mut self, high: &mut VecDeque<Task<N>>, low: &mut VecDeque<Task<N>>) {
        while let Some(task) = high.pop_front() {
            self.handle_task(task);
        }
        while let Some(task) = low.pop_front() {
            self.handle_task(task);
        }
    }

    async fn handle_ordered_ingress(
        &mut self,
        mut message: ingress::Message<N, E>,
        high: &mut VecDeque<Task<N>>,
        low: &mut VecDeque<Task<N>>,
    ) {
        loop {
            match message {
                ingress::Message::Send {
                    channel,
                    origin,
                    recipients,
                    message,
                    priority,
                } => {
                    Self::queue_task(high, low, (channel, origin, recipients, message), priority);
                }
                message => {
                    self.handle_tasks(high, low);
                    self.handle_ingress(message).await;
                    return;
                }
            }

            message = match self.ingress.try_recv() {
                Ok(message) => message,
                Err(_) => {
                    self.handle_tasks(high, low);
                    return;
                }
            };
        }
    }

    /// Run the simulated network.
    ///
    /// It is not necessary to invoke this method before modifying the network topology, however,
    /// no messages will be sent until this method is called.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        let mut high = VecDeque::new();
        let mut low = VecDeque::new();
        select_loop! {
            self.context,
            on_start => {
                let tick = match self.transmitter.next() {
                    Some(when) => Either::Left(self.context.sleep_until(when)),
                    None => Either::Right(future::pending()),
                };
            },
            on_stopped => {},
            _ = tick => {
                let now = self.context.current();
                let completions = self.transmitter.advance(now);
                self.process_completions(completions);
            },
            Some(message) = self.ingress.recv() else break => {
                self.handle_ordered_ingress(message, &mut high, &mut low)
                    .await;
            },
        }
    }
}

/// Provides known peers from the simulated network.
///
/// This is derived from tracked peer sets and is not a liveness signal.
pub struct ConnectedPeerProvider<N: Array, E: Clock> {
    me: N,
    ingress: mpsc::UnboundedSender<ingress::Message<N, E>>,
    peers: Vec<N>,
}

impl<N: Array, E: Clock> Clone for ConnectedPeerProvider<N, E> {
    fn clone(&self) -> Self {
        Self {
            me: self.me.clone(),
            ingress: self.ingress.clone(),
            peers: self.peers.clone(),
        }
    }
}

impl<N: Array, E: Clock> ConnectedPeerProvider<N, E> {
    const fn new(
        me: N,
        ingress: mpsc::UnboundedSender<ingress::Message<N, E>>,
        peers: Vec<N>,
    ) -> Self {
        Self { me, ingress, peers }
    }
}

impl<N: Array, E: Clock> Connected for ConnectedPeerProvider<N, E> {
    type Name = N;

    fn peers(&self) -> Vec<Self::Name> {
        self.peers.clone()
    }

    fn subscribe(&self) -> ring::Receiver<Vec<Self::Name>> {
        let (sender, receiver) = ring::channel(NZUsize!(1));
        let _ = self.ingress.send_lossy(ingress::Message::SubscribePeers {
            exclude: self.me.clone(),
            sender,
        });
        receiver
    }
}

/// Implementation of a [crate::Sender] for the simulated network without rate limiting.
///
/// This is the inner sender used by [`Sender`] which wraps it with rate limiting.
pub struct UnlimitedSender<N: Array, E: Clock> {
    me: N,
    channel: Channel,
    max_size: u32,
    sender: mpsc::UnboundedSender<ingress::Message<N, E>>,
    active: Arc<AtomicBool>,
}

impl<N: Array, E: Clock> Clone for UnlimitedSender<N, E> {
    fn clone(&self) -> Self {
        Self {
            me: self.me.clone(),
            channel: self.channel,
            max_size: self.max_size,
            sender: self.sender.clone(),
            active: self.active.clone(),
        }
    }
}

impl<N: Array, E: Clock> crate::UnlimitedSender for UnlimitedSender<N, E> {
    type Name = N;

    fn send(
        &mut self,
        recipients: Recipients<N>,
        message: impl Into<IoBufs> + Send,
        priority: bool,
    ) -> Unreliable<Feedback> {
        let message = message.into().coalesce();
        assert!(
            message.len() <= self.max_size as usize,
            "message too large: {} > {}",
            message.len(),
            self.max_size
        );

        if !self.active.load(Ordering::Acquire) || self.sender.is_closed() {
            return Unreliable::new(Feedback::Closed);
        }

        // The simulated network handles send submissions and topology updates
        // through the same ingress queue so callers can mutate links immediately
        // after `send` without racing the actor.
        if self.sender.send_lossy(ingress::Message::Send {
            channel: self.channel,
            origin: self.me.clone(),
            recipients,
            message,
            priority,
        }) {
            Unreliable::new(Feedback::Ok)
        } else {
            Unreliable::new(Feedback::Closed)
        }
    }
}

/// Implementation of a [crate::Sender] for the simulated network.
///
/// Sends follow the rules of [`LimitedSender`].
pub struct Sender<N: Array, E: Clock> {
    limited_sender: LimitedSender<E, UnlimitedSender<N, E>>,
}

impl<N: Array, E: Clock> Clone for Sender<N, E> {
    fn clone(&self) -> Self {
        Self {
            limited_sender: self.limited_sender.clone(),
        }
    }
}

impl<N: Array, E: Clock> Debug for Sender<N, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sender").finish_non_exhaustive()
    }
}

impl<N: Array, E: Clock> Sender<N, E> {
    fn new(
        me: N,
        channel: Channel,
        max_size: u32,
        ingress: mpsc::UnboundedSender<ingress::Message<N, E>>,
        connected_peers: Vec<N>,
        clock: E,
        quota: Quota,
    ) -> (Self, RegistrationGuard) {
        let active = Arc::new(AtomicBool::new(true));
        let unlimited_sender = UnlimitedSender {
            me: me.clone(),
            channel,
            max_size,
            sender: ingress.clone(),
            active: active.clone(),
        };
        let peer_source = ConnectedPeerProvider::new(me, ingress, connected_peers);
        let limited_sender = LimitedSender::new(unlimited_sender, quota, clock, peer_source);

        (Self { limited_sender }, RegistrationGuard { active })
    }

    /// Split this [Sender] into a [SplitOrigin::Primary] and [SplitOrigin::Secondary] sender.
    pub fn split_with<F: SplitForwarder<N>>(
        self,
        forwarder: F,
    ) -> (SplitSender<N, E, F>, SplitSender<N, E, F>) {
        (
            SplitSender {
                replica: SplitOrigin::Primary,
                inner: self.clone(),
                forwarder: forwarder.clone(),
            },
            SplitSender {
                replica: SplitOrigin::Secondary,
                inner: self,
                forwarder,
            },
        )
    }

    /// Returns the unique `recipients` that are not rate-limited, without charging them.
    #[cfg(test)]
    pub(crate) fn available(&mut self, recipients: Recipients<N>) -> Result<Vec<N>, SystemTime> {
        self.limited_sender.available(recipients)
    }
}

impl<N: Array, E: Clock> crate::Sender for Sender<N, E> {
    type Name = N;

    fn try_send(
        &mut self,
        recipients: Recipients<Self::Name>,
        message: impl Into<IoBufs> + Send,
        priority: bool,
    ) -> Result<Vec<Self::Name>, SendError> {
        self.limited_sender.try_send(recipients, message, priority)
    }
}

/// A sender that routes recipients per message via a user-provided function.
pub struct SplitSender<N: Array, E: Clock, F: SplitForwarder<N>> {
    replica: SplitOrigin,
    inner: Sender<N, E>,
    forwarder: F,
}

impl<N: Array, E: Clock, F: SplitForwarder<N>> Clone for SplitSender<N, E, F> {
    fn clone(&self) -> Self {
        Self {
            replica: self.replica,
            inner: self.inner.clone(),
            forwarder: self.forwarder.clone(),
        }
    }
}

impl<N: Array, E: Clock, F: SplitForwarder<N>> std::fmt::Debug for SplitSender<N, E, F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SplitSender")
            .field("replica", &self.replica)
            .field("inner", &self.inner)
            .finish()
    }
}

impl<N: Array, E: Clock, F: SplitForwarder<N>> crate::Sender for SplitSender<N, E, F> {
    type Name = N;

    fn try_send(
        &mut self,
        recipients: Recipients<Self::Name>,
        message: impl Into<IoBufs> + Send,
        priority: bool,
    ) -> Result<Vec<Self::Name>, SendError> {
        // Convert to IoBuf here since forwarder needs to inspect the message
        let message = message.into().coalesce();

        // Determine the set of recipients that will receive the message
        let Some(forwarded) = (self.forwarder)(self.replica, &recipients, &message) else {
            return Err(SendError::Rejected);
        };

        // SplitForwarder does not enforce any relationship between the original recipients and
        // the forwarded recipients, so rate limit only the forwarded recipients.
        self.inner
            .limited_sender
            .try_send(forwarded, message, priority)
    }
}

type MessageReceiver<N> = mpsc::UnboundedReceiver<NetworkMessage<N>>;
type ChannelRegistration<N> = (
    Channel,
    RegistrationGuard,
    oneshot::Sender<MessageReceiver<N>>,
);

/// Implementation of a [crate::Receiver] for the simulated network.
#[derive(Debug)]
pub struct Receiver<N: Array> {
    receiver: MessageReceiver<N>,
    capacity: NonZeroUsize,
}

impl<N: Array> crate::Receiver for Receiver<N> {
    type Error = Error;
    type Name = N;

    async fn recv(&mut self) -> Result<NetworkMessage<Self::Name>, Error> {
        self.receiver.recv().await.ok_or(Error::NetworkClosed)
    }

    fn capacity(&self) -> NonZeroUsize {
        self.capacity
    }
}

impl<N: Array> Receiver<N> {
    /// Split this [Receiver] into a [SplitTarget::Primary] and [SplitTarget::Secondary] receiver.
    pub fn split_with<E: Spawner, R: SplitRouter<N>>(
        mut self,
        context: E,
        router: R,
    ) -> (Self, Self) {
        let capacity = self.capacity;
        let (primary_tx, primary_rx) = mpsc::unbounded_channel();
        let (secondary_tx, secondary_rx) = mpsc::unbounded_channel();
        context.spawn(move |_| async move {
            while let Some(message) = self.receiver.recv().await {
                // Route message to the appropriate target
                let direction = router(&message);
                match direction {
                    SplitTarget::None => {}
                    SplitTarget::Primary => {
                        if let Err(err) = primary_tx.send(message) {
                            error!(?err, "failed to send message to primary");
                        }
                    }
                    SplitTarget::Secondary => {
                        if let Err(err) = secondary_tx.send(message) {
                            error!(?err, "failed to send message to secondary");
                        }
                    }
                    SplitTarget::Both => {
                        if let Err(err) = primary_tx.send(message.clone()) {
                            error!(?err, "failed to send message to primary");
                        }
                        if let Err(err) = secondary_tx.send(message) {
                            error!(?err, "failed to send message to secondary");
                        }
                    }
                }

                // Exit if both channels are closed
                if primary_tx.is_closed() && secondary_tx.is_closed() {
                    break;
                }
            }
        });

        (
            Self {
                receiver: primary_rx,
                capacity,
            },
            Self {
                receiver: secondary_rx,
                capacity,
            },
        )
    }
}

/// A peer in the simulated network.
///
/// The peer can register channels, which allows it to receive messages sent to the channel from other peers.
struct Peer<N: Array> {
    // Socket address that the peer is listening on
    socket: SocketAddr,

    // Control to register new channels
    control: mpsc::UnboundedSender<ChannelRegistration<N>>,

    // Peer sets that the peer tracks
    tracker: Tracker<N>,
}

impl<N: Array> Peer<N> {
    /// Create and return a new peer.
    ///
    /// The peer will listen for incoming connections on the given `socket` address.
    /// `max_frame_size` is the maximum size of an internal framed message.
    /// `tracker` holds the peer sets that the peer starts with.
    async fn new<E: Spawner + RNetwork + Metrics + Clock>(
        context: E,
        name: N,
        socket: SocketAddr,
        max_frame_size: u32,
        tracker: Tracker<N>,
    ) -> Self {
        // The control is used to register channels.
        let (control_sender, mut control_receiver): (
            mpsc::UnboundedSender<ChannelRegistration<N>>,
            _,
        ) = mpsc::unbounded_channel();

        // Whenever a message is received from a peer, it is placed in the inbox.
        // The router polls the inbox and forwards the message to the appropriate mailbox.
        let (inbox_sender, mut inbox_receiver) = mpsc::unbounded_channel();

        // Spawn router
        context.child("router").spawn(|context| async move {
            // Map of channels to mailboxes (senders to particular channels)
            let mut mailboxes = HashMap::new();

            // Continually listen for control messages and outbound messages
            select_loop! {
                context,
                on_stopped => {},
                // Listen for control messages, which are used to register channels
                Some((channel, guard, result_tx)) = control_receiver.recv() else break => {
                    // Register channel
                    let (receiver_tx, receiver_rx) = mpsc::unbounded_channel();
                    if mailboxes.insert(channel, (receiver_tx, guard)).is_some() {
                        warn!(?name, ?channel, "overwriting existing channel");
                    }
                    result_tx.send(receiver_rx).unwrap();
                },

                // Listen for messages from the inbox, which are forwarded to the appropriate mailbox
                Some((channel, message)) = inbox_receiver.recv() else break => {
                    // Send message to mailbox
                    match mailboxes.get_mut(&channel) {
                        Some((receiver_tx, _)) => {
                            if let Err(err) = receiver_tx.send(message) {
                                debug!(?err, "failed to send message to mailbox");
                            }
                        }
                        None => {
                            trace!(
                                recipient = ?name,
                                channel,
                                reason = "missing channel",
                                "dropping message",
                            );
                        }
                    }
                },
            }
        });

        // Spawn a task that accepts new connections and spawns a task for each connection
        let (ready_tx, ready_rx) = oneshot::channel();
        context.child("listener").spawn(move |context| async move {
            // Initialize listener
            let mut listener = context.bind(socket).await.unwrap();
            let _ = ready_tx.send(());

            // Continually accept new connections
            while let Ok((_, _, mut stream)) = listener.accept().await {
                // New connection accepted. Spawn a task for this connection
                context.child("receiver").spawn({
                    let inbox_sender = inbox_sender.clone();
                    move |_| async move {
                        // Receive dialer's name as a handshake, bounded by its fixed encoded size
                        let name_size = u32::try_from(N::SIZE).expect("name size must fit in u32");
                        let dialer = match recv_frame(&mut stream, name_size).await {
                            Ok(data) => data,
                            Err(_) => {
                                error!("failed to receive name from dialer");
                                return;
                            }
                        };
                        let Ok(dialer) = N::decode(dialer.coalesce()) else {
                            error!("received name is invalid");
                            return;
                        };

                        // Continually receive messages from the dialer and send them to the inbox
                        while let Ok(data) = recv_frame(&mut stream, max_frame_size).await {
                            let data = data.coalesce();
                            let channel = Channel::from_be_bytes(
                                data.as_ref()[..Channel::SIZE].try_into().unwrap(),
                            );
                            let message = data.slice(Channel::SIZE..);
                            if let Err(err) =
                                inbox_sender.send((channel, (dialer.clone(), message)))
                            {
                                debug!(?err, "failed to send message to mailbox");
                                break;
                            }
                        }
                    }
                });
            }
        });

        // Wait for listener to start before returning
        let _ = ready_rx.await;

        // Return peer
        Self {
            socket,
            control: control_sender,
            tracker,
        }
    }

    /// Register a channel with the peer.
    ///
    /// This allows the peer to receive messages sent to the channel.
    /// Returns a receiver that can be used to receive messages sent to the channel.
    async fn register(
        &mut self,
        channel: Channel,
        guard: RegistrationGuard,
    ) -> Result<MessageReceiver<N>, Error> {
        let (result_tx, result_rx) = oneshot::channel();
        self.control
            .send((channel, guard, result_tx))
            .map_err(|_| Error::NetworkClosed)?;
        result_rx.await.map_err(|_| Error::NetworkClosed)
    }
}

// A unidirectional link between two peers.
// Messages can be sent over the link with a given latency, jitter, and success rate.
struct Link {
    sampler: Normal<f64>,
    success_rate: Probability,
    // Messages with their receive time for ordered delivery
    inbox: mpsc::UnboundedSender<(Channel, IoBuf, SystemTime)>,
}

/// Buffered payload waiting for earlier messages on the same link to complete.
impl Link {
    #[allow(clippy::too_many_arguments)]
    fn new<E: Spawner + RNetwork + Clock + Metrics, N: Array>(
        context: &mut E,
        dialer: N,
        receiver: N,
        socket: SocketAddr,
        sampler: Normal<f64>,
        success_rate: Probability,
        max_frame_size: u32,
        received_messages: CounterFamily<metrics::Message>,
    ) -> Self {
        // Spawn a task that will wait for messages to be sent to the link and then send them
        // over the network.
        let (inbox, mut outbox) = mpsc::unbounded_channel::<(Channel, IoBuf, SystemTime)>();
        context.child("link").spawn(move |context| async move {
            // Dial the peer and handshake by sending it the dialer's name, bounded by its fixed
            // encoded size
            let (mut sink, _) = context.dial(socket).await.unwrap();
            let name_size = u32::try_from(N::SIZE).expect("name size must fit in u32");
            if let Err(err) = send_frame(&mut sink, dialer.encode(), name_size).await {
                error!(?err, "failed to send name to listener");
                return;
            }

            // Process messages in order, waiting for their receive time
            while let Some((channel, message, receive_complete_at)) = outbox.recv().await {
                // Wait until the message should arrive at receiver
                context.sleep_until(receive_complete_at).await;

                // Send the channel ahead of the message without copying the message
                let mut data = IoBufs::from(message);
                data.prepend(IoBuf::copy_from_slice(&channel.to_be_bytes()));
                let _ = send_frame(&mut sink, data, max_frame_size).await;

                // Bump received messages metric
                received_messages
                    .get_or_create(&metrics::Message::new(&dialer, &receiver, channel))
                    .inc();
            }
        });

        Self {
            sampler,
            success_rate,
            inbox,
        }
    }

    // Send a message over the link with receive timing.
    fn send(
        &mut self,
        channel: Channel,
        message: IoBuf,
        receive_complete_at: SystemTime,
    ) -> Result<(), Error> {
        self.inbox
            .send((channel, message, receive_complete_at))
            .map_err(|_| Error::NetworkClosed)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Manager as _, Provider, Receiver as _, Recipients, Sender as _, TrackedPeers};
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_runtime::{Quota, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{NZUsize, ordered::Set, probability, sequence::FixedBytes};
    use futures::FutureExt;
    use std::num::NonZeroU32;

    const MAX_MESSAGE_SIZE: u32 = 1024 * 1024;

    /// Default rate limit set high enough to not interfere with normal operation
    const TEST_QUOTA: Quota = Quota::per_second(NonZeroU32::MAX);

    async fn send_when_ready(
        context: &deterministic::Context,
        sender: &mut Sender<ed25519::PublicKey, deterministic::Context>,
        recipients: Recipients<ed25519::PublicKey>,
        expected_recipients: usize,
        message: Vec<u8>,
        priority: bool,
    ) -> SystemTime {
        loop {
            if sender.available(recipients.clone()).unwrap().len() == expected_recipients {
                sender.send(recipients, message, priority);
                return context.current();
            }
            context.sleep(Duration::from_millis(1)).await;
        }
    }

    /// [`Network::new_with_peers`] seeds peers; controls can register channels and add a link once;
    /// a duplicate link between the same pair returns [`Error::LinkExists`].
    #[test]
    fn test_register_and_link() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            // Create two public keys
            let pk1 = ed25519::PrivateKey::from_seed(1).public_key();
            let pk2 = ed25519::PrivateKey::from_seed(2).public_key();
            let peers = [pk1.clone(), pk2.clone()];

            let (network, oracle) =
                Network::new_with_peers(context.child("network"), cfg, peers).await;
            network.start();

            let control = oracle.control(pk1.clone());
            control.register(0, TEST_QUOTA).await.unwrap();
            control.register(1, TEST_QUOTA).await.unwrap();
            let control = oracle.control(pk2.clone());
            control.register(0, TEST_QUOTA).await.unwrap();
            control.register(1, TEST_QUOTA).await.unwrap();

            // Overwrite if registering again
            control.register(1, TEST_QUOTA).await.unwrap();

            // Add link
            let link = ingress::Link {
                latency: Duration::from_millis(2),
                jitter: Duration::from_millis(1),
                success_rate: probability!(0.9),
            };
            oracle
                .add_link(pk1.clone(), pk2.clone(), link.clone())
                .await
                .unwrap();

            // Expect error when adding link again
            assert!(matches!(
                oracle.add_link(pk1, pk2, link).await,
                Err(Error::LinkExists)
            ));
        });
    }

    /// [`Config::max_size`] must leave enough frame capacity for internal overhead.
    #[test]
    #[should_panic(expected = "maximum frame size overflow")]
    fn test_max_size_overflow_panics() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: u32::MAX,
                max_peers_per_set: NZUsize!(1),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            };
            let _ = Network::<deterministic::Context, ed25519::PublicKey>::new(
                context.child("network"),
                cfg,
            );
        });
    }

    /// [`Config::max_size`] limits the payload without counting the internal channel identifier.
    #[test]
    fn test_max_size_applies_to_payload() {
        const MAX_SIZE: usize = 64;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_SIZE as u32,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            };
            let (network, oracle) = Network::new(context.child("network"), cfg);
            let network_handle = network.start();

            let sender_pk = ed25519::PrivateKey::from_seed(1).public_key();
            let recipient_pk = ed25519::PrivateKey::from_seed(2).public_key();

            let mut manager = oracle.manager();
            manager.track(
                0,
                Set::try_from([sender_pk.clone(), recipient_pk.clone()]).unwrap(),
            );

            let (mut sender, _) = oracle
                .control(sender_pk.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut receiver) = oracle
                .control(recipient_pk.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            oracle
                .add_link(
                    sender_pk.clone(),
                    recipient_pk.clone(),
                    ingress::Link {
                        latency: Duration::ZERO,
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            let message = vec![42; MAX_SIZE];
            send_when_ready(
                &context,
                &mut sender,
                Recipients::One(recipient_pk),
                1,
                message.clone(),
                false,
            )
            .await;

            let (origin, received) = context
                .timeout(Duration::from_secs(1), async move { receiver.recv().await })
                .await
                .expect("maximum-sized payload was not delivered")
                .unwrap();
            assert_eq!(origin, sender_pk);
            assert_eq!(received, message.as_slice());

            drop(oracle);
            drop(sender);
            network_handle.abort();
        });
    }

    /// The name a dialer sends to open a link is bounded by the name's own size, so a name longer
    /// than [`Config::max_size`] still connects.
    #[test]
    fn test_name_larger_than_max_size_connects() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: 1,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            };
            let (network, oracle) =
                Network::<_, FixedBytes<64>>::new(context.child("network"), cfg);
            let network_handle = network.start();

            let sender_name = FixedBytes::new([1; 64]);
            let recipient_name = FixedBytes::new([2; 64]);
            let mut manager = oracle.manager();
            manager.track(
                0,
                Set::try_from([sender_name.clone(), recipient_name.clone()]).unwrap(),
            );
            let (mut sender, _) = oracle
                .control(sender_name.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut receiver) = oracle
                .control(recipient_name.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            oracle
                .add_link(
                    sender_name.clone(),
                    recipient_name.clone(),
                    ingress::Link {
                        latency: Duration::ZERO,
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Send across the link and expect delivery.
            sender.send(Recipients::One(recipient_name.clone()), vec![7], false);
            let (origin, received) = context
                .timeout(Duration::from_secs(1), async move { receiver.recv().await })
                .await
                .expect("message over a link with a long name was not delivered")
                .unwrap();
            assert_eq!(origin, sender_name);
            assert_eq!(received, [7u8].as_slice());

            drop(oracle);
            drop(sender);
            network_handle.abort();
        });
    }

    /// [`Network::new_with_split_peers`] registers id `0` with separate primary and secondary sets,
    /// exposes the same split from [`Manager::peer_set`], and emits a matching [`PeerSetUpdate`] on subscribe.
    #[test]
    fn test_new_with_split_peers_seeds_initial_update() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            let primary = ed25519::PrivateKey::from_seed(11).public_key();
            let secondary = ed25519::PrivateKey::from_seed(12).public_key();

            let (network, oracle) = Network::new_with_split_peers(
                context.child("network"),
                cfg,
                [primary.clone()],
                [secondary.clone()],
            )
            .await;
            network.start();

            let mut manager = oracle.manager();
            let peer_set = manager.peer_set(0).await.unwrap();
            assert_eq!(peer_set.primary, Set::try_from([primary.clone()]).unwrap());
            assert_eq!(
                peer_set.secondary,
                Set::try_from([secondary.clone()]).unwrap()
            );

            let mut updates = manager.subscribe().await;
            let update = updates.recv().await.unwrap();
            assert_eq!(update.index, 0);
            assert_eq!(
                update.latest.primary,
                Set::try_from([primary.clone()]).unwrap()
            );
            assert_eq!(
                update.latest.secondary,
                Set::try_from([secondary.clone()]).unwrap()
            );
            assert_eq!(update.all.primary, Set::try_from([primary]).unwrap());
            assert_eq!(update.all.secondary, Set::try_from([secondary]).unwrap());
        });
    }

    #[test]
    fn test_max_peers_per_set_allows_larger_union_across_sets() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(2),
            };
            let (mut network, _oracle) = Network::new(context.child("network"), cfg);
            let peer_1 = ed25519::PrivateKey::from_seed(1).public_key();
            let peer_2 = ed25519::PrivateKey::from_seed(2).public_key();
            let peer_3 = ed25519::PrivateKey::from_seed(3).public_key();

            // Each set contains two identities. Their combined union may be larger than either
            // individual set.
            assert!(
                network
                    .register_tracked_peer_set(
                        None,
                        0,
                        TrackedPeers::new(
                            Set::try_from([peer_1]).unwrap(),
                            Set::try_from([peer_2.clone()]).unwrap(),
                        ),
                    )
                    .await
            );
            assert!(
                network
                    .register_tracked_peer_set(
                        None,
                        1,
                        TrackedPeers::new(
                            Set::try_from([peer_2]).unwrap(),
                            Set::try_from([peer_3]).unwrap(),
                        ),
                    )
                    .await
            );
            assert_eq!(network.network_tracker.counts.len(), 3);
        });
    }

    #[test]
    #[should_panic(expected = "peer set too large: 3 > 2")]
    fn test_max_peers_per_set_rejects_primary_secondary_union() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            };
            let (mut network, _oracle) = Network::new(context.child("network"), cfg);
            let peer_1 = ed25519::PrivateKey::from_seed(1).public_key();
            let peer_2 = ed25519::PrivateKey::from_seed(2).public_key();
            let peer_3 = ed25519::PrivateKey::from_seed(3).public_key();

            network
                .register_tracked_peer_set(
                    None,
                    0,
                    TrackedPeers::new(
                        Set::try_from([peer_1, peer_2.clone()]).unwrap(),
                        Set::try_from([peer_2, peer_3]).unwrap(),
                    ),
                )
                .await;
        });
    }

    /// A set tracked through a peer's own manager counts the peer once when the set lists it.
    #[test]
    fn test_max_peers_per_set_counts_listed_owner_once() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Limit each peer set to two identities
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            };
            let (mut network, _oracle) = Network::new(context.child("network"), cfg);
            let peer_1 = ed25519::PrivateKey::from_seed(1).public_key();
            let peer_2 = ed25519::PrivateKey::from_seed(2).public_key();

            // The owner and one other peer fill the limit, so the set is accepted
            assert!(
                network
                    .register_tracked_peer_set(
                        Some(&peer_1),
                        0,
                        TrackedPeers::new(
                            Set::try_from([peer_1.clone(), peer_2]).unwrap(),
                            Set::default(),
                        ),
                    )
                    .await
            );
        });
    }

    /// A set tracked through a peer's own manager counts the peer even when the set omits it.
    #[test]
    #[should_panic(expected = "peer set too large: 3 > 2")]
    fn test_max_peers_per_set_counts_omitted_owner() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Limit each peer set to two identities
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            };
            let (mut network, _oracle) = Network::new(context.child("network"), cfg);
            let peer_1 = ed25519::PrivateKey::from_seed(1).public_key();
            let peer_2 = ed25519::PrivateKey::from_seed(2).public_key();
            let peer_3 = ed25519::PrivateKey::from_seed(3).public_key();

            // Two other peers and the omitted owner exceed the limit
            network
                .register_tracked_peer_set(
                    Some(&peer_1),
                    0,
                    TrackedPeers::new(Set::try_from([peer_2, peer_3]).unwrap(), Set::default()),
                )
                .await;
        });
    }

    #[test]
    fn test_peer_set_size_deduplicates_roles_and_sets() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(2),
            };
            let (mut network, _oracle) = Network::new(context.child("network"), cfg);
            let peer_1 = ed25519::PrivateKey::from_seed(1).public_key();
            let peer_2 = ed25519::PrivateKey::from_seed(2).public_key();

            // Within a set, a primary identity is not also counted as secondary. Across retained
            // sets, each identity may still hold one reference in each role.
            assert!(
                network
                    .register_tracked_peer_set(
                        None,
                        0,
                        TrackedPeers::new(
                            Set::try_from([peer_1.clone()]).unwrap(),
                            Set::try_from([peer_1.clone(), peer_2.clone()]).unwrap(),
                        ),
                    )
                    .await
            );
            assert!(
                network
                    .register_tracked_peer_set(
                        None,
                        1,
                        TrackedPeers::new(
                            Set::try_from([peer_2.clone()]).unwrap(),
                            Set::try_from([peer_1.clone()]).unwrap(),
                        ),
                    )
                    .await
            );

            assert_eq!(network.network_tracker.counts.len(), 2);
            let peer_1_counts = network.network_tracker.counts.get(&peer_1).unwrap();
            assert_eq!(peer_1_counts.primary, 1);
            assert_eq!(peer_1_counts.secondary, 1);
            let peer_2_counts = network.network_tracker.counts.get(&peer_2).unwrap();
            assert_eq!(peer_2_counts.primary, 1);
            assert_eq!(peer_2_counts.secondary, 1);
        });
    }

    /// Split sender/receiver routes each half to a different neighbor: primary out goes only to `peer_a`,
    /// secondary out only to `peer_b`, and inbound mail is demuxed by sender id.
    #[test]
    fn test_split_channel_single() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(3),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            let (network, oracle) = Network::new(context.child("network"), cfg);
            network.start();

            // Create a "twin" node that will be split, plus two normal peers
            let twin = ed25519::PrivateKey::from_seed(20).public_key();
            let peer_a = ed25519::PrivateKey::from_seed(21).public_key();
            let peer_b = ed25519::PrivateKey::from_seed(22).public_key();

            // Register all peers
            let mut manager = oracle.manager();
            manager.track(
                0,
                Set::try_from([twin.clone(), peer_a.clone(), peer_b.clone()]).unwrap(),
            );

            // Register normal peers
            let (mut peer_a_sender, mut peer_a_recv) = oracle
                .control(peer_a.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (mut peer_b_sender, mut peer_b_recv) = oracle
                .control(peer_b.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            // Register and split the twin's channel:
            // - Primary sends only to peer_a
            // - Secondary sends only to peer_b
            // - Messages from peer_a go to primary receiver
            // - Messages from peer_b go to secondary receiver
            let (twin_sender, twin_receiver) = oracle
                .control(twin.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let peer_a_for_router = peer_a.clone();
            let peer_b_for_router = peer_b.clone();
            let (mut twin_primary_sender, mut twin_secondary_sender) =
                twin_sender.split_with(move |origin, _, _| match origin {
                    SplitOrigin::Primary => Some(Recipients::One(peer_a_for_router.clone())),
                    SplitOrigin::Secondary => Some(Recipients::One(peer_b_for_router.clone())),
                });
            let peer_a_for_recv = peer_a.clone();
            let peer_b_for_recv = peer_b.clone();
            let (mut twin_primary_recv, mut twin_secondary_recv) =
                twin_receiver.split_with(context.child("split_receiver"), move |(sender, _)| {
                    if sender == &peer_a_for_recv {
                        SplitTarget::Primary
                    } else if sender == &peer_b_for_recv {
                        SplitTarget::Secondary
                    } else {
                        panic!("unexpected sender");
                    }
                });

            // Establish bidirectional links
            let link = ingress::Link {
                latency: Duration::from_millis(0),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(peer_a.clone(), twin.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(twin.clone(), peer_a.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(peer_b.clone(), twin.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(twin.clone(), peer_b.clone(), link.clone())
                .await
                .unwrap();

            // Send messages in both directions
            peer_a_sender.send(Recipients::One(twin.clone()), b"from_a", false);
            peer_b_sender.send(Recipients::One(twin.clone()), b"from_b", false);
            twin_primary_sender.send(Recipients::All, b"primary_out", false);
            twin_secondary_sender.send(Recipients::All, b"secondary_out", false);

            // Verify routing: peer_a messages go to primary, peer_b to secondary
            let (sender, payload) = twin_primary_recv.recv().await.unwrap();
            assert_eq!(sender, peer_a);
            assert_eq!(payload, b"from_a");
            let (sender, payload) = twin_secondary_recv.recv().await.unwrap();
            assert_eq!(sender, peer_b);
            assert_eq!(payload, b"from_b");

            // Verify routing: primary sends to peer_a, secondary to peer_b
            let (sender, payload) = peer_a_recv.recv().await.unwrap();
            assert_eq!(sender, twin);
            assert_eq!(payload, b"primary_out");
            let (sender, payload) = peer_b_recv.recv().await.unwrap();
            assert_eq!(sender, twin);
            assert_eq!(payload, b"secondary_out");
        });
    }

    /// When both split halves use [`SplitTarget::Both`], a single inbound message is delivered to primary and secondary receivers.
    #[test]
    fn test_split_channel_both() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            let (network, oracle) = Network::new(context.child("network"), cfg);
            network.start();

            // Create a "twin" node that will be split, plus a third peer
            let twin = ed25519::PrivateKey::from_seed(30).public_key();
            let peer_c = ed25519::PrivateKey::from_seed(31).public_key();

            // Register all peers
            let mut manager = oracle.manager();
            manager.track(0, Set::try_from([twin.clone(), peer_c.clone()]).unwrap());

            // Register normal peer
            let (mut peer_c_sender, _peer_c_recv) = oracle
                .control(peer_c.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            // Register and split the twin's channel with a router that sends to Both
            let (twin_sender, twin_receiver) = oracle
                .control(twin.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_twin_primary_sender, _twin_secondary_sender) =
                twin_sender.split_with(|_origin, recipients, _| Some(recipients.clone()));
            let (mut twin_primary_recv, mut twin_secondary_recv) = twin_receiver
                .split_with(context.child("split_receiver_both"), |_| SplitTarget::Both);

            // Establish bidirectional links
            let link = ingress::Link {
                latency: Duration::from_millis(0),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(peer_c.clone(), twin.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(twin.clone(), peer_c.clone(), link)
                .await
                .unwrap();

            // Send a message from peer_c to twin
            peer_c_sender.send(Recipients::One(twin.clone()), b"to_both", false);

            // Verify both receivers get the message
            let (sender, payload) = twin_primary_recv.recv().await.unwrap();
            assert_eq!(sender, peer_c);
            assert_eq!(payload, b"to_both");
            let (sender, payload) = twin_secondary_recv.recv().await.unwrap();
            assert_eq!(sender, peer_c);
            assert_eq!(payload, b"to_both");
        });
    }

    /// [`SplitTarget::None`] and a send router returning `None` drop traffic: inbound is not
    /// delivered to either half, and outbound sends report no recipients after the split forwarder
    /// drops them.
    #[test]
    fn test_split_channel_none() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            let (network, oracle) = Network::new(context.child("network"), cfg);
            network.start();

            // Create a "twin" node that will be split, plus a third peer
            let twin = ed25519::PrivateKey::from_seed(30).public_key();
            let peer_c = ed25519::PrivateKey::from_seed(31).public_key();

            // Register all peers
            let mut manager = oracle.manager();
            manager.track(0, Set::try_from([twin.clone(), peer_c.clone()]).unwrap());

            // Register normal peer
            let (mut peer_c_sender, _peer_c_recv) = oracle
                .control(peer_c.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            // Register and split the twin's channel with a router that sends to Both
            let (twin_sender, twin_receiver) = oracle
                .control(twin.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (mut twin_primary_sender, mut twin_secondary_sender) =
                twin_sender.split_with(|_origin, _, _| None);
            let (mut twin_primary_recv, mut twin_secondary_recv) = twin_receiver
                .split_with(context.child("split_receiver_both"), |_| SplitTarget::None);

            // Establish bidirectional links
            let link = ingress::Link {
                latency: Duration::from_millis(0),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(peer_c.clone(), twin.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(twin.clone(), peer_c.clone(), link)
                .await
                .unwrap();

            // Send a message from peer_c to twin
            let sent = peer_c_sender.send(Recipients::One(twin.clone()), b"to_both", false);
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0], twin);

            // Verify both receivers get the message
            context.sleep(Duration::from_millis(100)).await;
            assert!(twin_primary_recv.recv().now_or_never().is_none());
            assert!(twin_secondary_recv.recv().now_or_never().is_none());

            // Send a message from twin to peer_c
            let sent = twin_primary_sender.send(Recipients::One(peer_c.clone()), b"to_both", false);
            assert!(sent.is_empty());

            // Send a message from twin to peer_c
            let sent =
                twin_secondary_sender.send(Recipients::One(peer_c.clone()), b"to_both", false);
            assert!(sent.is_empty());
        });
    }

    /// A split sender only charges the rate limit of the recipients its forwarder selects.
    #[test]
    fn test_split_sender_charges_forwarded_recipients() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(3),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            let (network, oracle) = Network::new(context.child("network"), cfg);
            network.start();

            let twin = ed25519::PrivateKey::from_seed(20).public_key();
            let peer_a = ed25519::PrivateKey::from_seed(21).public_key();
            let peer_b = ed25519::PrivateKey::from_seed(22).public_key();
            let mut manager = oracle.manager();
            manager.track(
                0,
                Set::try_from([twin.clone(), peer_a.clone(), peer_b.clone()]).unwrap(),
            );
            let (_peer_a_sender, mut peer_a_recv) = oracle
                .control(peer_a.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_peer_b_sender, mut peer_b_recv) = oracle
                .control(peer_b.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            // Primary forwards only to peer_a and secondary drops every message
            let quota = Quota::per_second(NonZeroU32::MIN);
            let (twin_sender, _twin_receiver) = oracle
                .control(twin.clone())
                .register(0, quota)
                .await
                .unwrap();
            let forwarded = peer_a.clone();
            let (mut twin_primary_sender, mut twin_secondary_sender) =
                twin_sender.split_with(move |origin, _, _| match origin {
                    SplitOrigin::Primary => Some(Recipients::One(forwarded.clone())),
                    SplitOrigin::Secondary => None,
                });

            let link = ingress::Link {
                latency: Duration::from_millis(0),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            for peer in [&peer_a, &peer_b] {
                oracle
                    .add_link(twin.clone(), peer.clone(), link.clone())
                    .await
                    .unwrap();
            }

            // A message dropped by the forwarder charges no one
            let both = Recipients::Some(vec![peer_a.clone(), peer_b.clone()]);
            assert_eq!(
                twin_secondary_sender.try_send(both.clone(), b"dropped", false),
                Err(SendError::Rejected)
            );

            // A message addressed to both peers is only forwarded to peer_a
            assert_eq!(
                twin_primary_sender.try_send(both.clone(), b"forwarded", false),
                Ok(vec![peer_a.clone()])
            );
            let (sender, payload) = peer_a_recv.recv().await.unwrap();
            assert_eq!(sender, twin);
            assert_eq!(payload, b"forwarded");

            // Only peer_a was charged
            assert!(
                twin_primary_sender
                    .inner
                    .available(Recipients::One(peer_b.clone()))
                    .is_ok()
            );
            let retry = twin_secondary_sender
                .inner
                .available(Recipients::One(peer_a.clone()))
                .unwrap_err();

            // The forwarded recipient is rate limited even if the original recipient is not, and
            // the send reports the forwarded recipient's retry time
            assert_eq!(
                twin_primary_sender.try_send(Recipients::One(peer_b.clone()), b"limited", false),
                Err(SendError::Limited(retry))
            );
            context.sleep(Duration::from_millis(100)).await;
            assert!(peer_a_recv.recv().now_or_never().is_none());
            assert!(peer_b_recv.recv().now_or_never().is_none());
        });
    }

    /// A message that spends a recipient's quota through a competing clone when converted, before
    /// the sender tests the rate limit.
    struct Contending {
        competitor: Sender<ed25519::PublicKey, deterministic::Context>,
        peer: ed25519::PublicKey,
    }

    impl From<Contending> for IoBufs {
        fn from(mut contending: Contending) -> Self {
            let peer = contending.peer;
            assert_eq!(
                contending
                    .competitor
                    .try_send(Recipients::One(peer.clone()), b"winner", false),
                Ok(vec![peer])
            );
            Self::from(b"loser".as_slice())
        }
    }

    /// [`crate::Sender::send`] converts the message before it tests the rate limit, so it skips a
    /// recipient whose quota a clone spends during the conversion.
    #[test]
    fn test_sender_send_returns_recipients_after_contention() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(3),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            let (network, oracle) = Network::new(context.child("network"), cfg);
            network.start();

            let me = ed25519::PrivateKey::from_seed(30).public_key();
            let peer_a = ed25519::PrivateKey::from_seed(31).public_key();
            let peer_b = ed25519::PrivateKey::from_seed(32).public_key();
            let (mut sender, _receiver) = oracle
                .control(me)
                .register(0, Quota::per_second(NonZeroU32::MIN))
                .await
                .unwrap();

            // A clone spends peer_a's quota while the message converts
            let message = Contending {
                competitor: sender.clone(),
                peer: peer_a.clone(),
            };
            let both = Recipients::Some(vec![peer_a.clone(), peer_b.clone()]);
            let sent = crate::Sender::send(&mut sender, both, message, false);
            assert_eq!(sent, vec![peer_b]);

            // A send whose every recipient was spent by a clone reaches no one and reports the
            // retry time
            context.sleep(Duration::from_secs(1)).await;
            let message = Contending {
                competitor: sender.clone(),
                peer: peer_a.clone(),
            };
            let result = sender.try_send(Recipients::One(peer_a), message, false);
            assert!(matches!(result, Err(SendError::Limited(_))));
        });
    }

    /// [`crate::Sender::send`] on a split sender returns the recipients its forwarder selected.
    #[test]
    fn test_split_sender_send_returns_forwarded_recipients() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(3),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            let (network, oracle) = Network::new(context.child("network"), cfg);
            network.start();

            let twin = ed25519::PrivateKey::from_seed(40).public_key();
            let peer_a = ed25519::PrivateKey::from_seed(41).public_key();
            let peer_b = ed25519::PrivateKey::from_seed(42).public_key();
            let peer_c = ed25519::PrivateKey::from_seed(43).public_key();
            let (mut twin_sender, _twin_receiver) = oracle
                .control(twin.clone())
                .register(0, Quota::per_second(NonZeroU32::MIN))
                .await
                .unwrap();
            let sent = crate::Sender::send(
                &mut twin_sender,
                Recipients::One(peer_a.clone()),
                b"first",
                false,
            );
            assert_eq!(sent, vec![peer_a.clone()]);

            // The sender started with an empty roster. Wait for the network to publish A and C.
            let mut manager = oracle.manager();
            manager.track(
                0,
                Set::try_from([twin, peer_a.clone(), peer_c.clone()]).unwrap(),
            );
            assert!(manager.peer_set(0).await.is_some());

            let (mut primary, mut secondary) =
                twin_sender.split_with(|origin, _, _| match origin {
                    SplitOrigin::Primary => Some(Recipients::All),
                    SplitOrigin::Secondary => None,
                });

            // The forwarder broadcasts, which should charge only C: A already spent its quota. The
            // send is addressed to A alone, so only the forwarded recipients may be rate limited.
            let sent = crate::Sender::send(
                &mut primary,
                Recipients::One(peer_a.clone()),
                b"forwarded",
                false,
            );
            assert_eq!(sent, vec![peer_c.clone()]);
            assert!(primary.inner.available(Recipients::One(peer_c)).is_err());
            assert!(
                primary
                    .inner
                    .available(Recipients::One(peer_b.clone()))
                    .is_ok()
            );
            let both = Recipients::Some(vec![peer_a, peer_b]);
            let sent = crate::Sender::send(&mut secondary, both, b"dropped", false);
            assert!(sent.is_empty());
        });
    }

    /// [`Manager::track`] indices may arrive out of order: older indices are ignored; subscribers see updates in commit order
    /// and [`PeerSetUpdate::all`] accumulates primaries across applied sets.
    #[test]
    fn test_unordered_peer_sets() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            let (network, oracle) = Network::new(context.child("network"), cfg);
            network.start();

            // Create two public keys
            let pk1 = ed25519::PrivateKey::from_seed(1).public_key();
            let pk2 = ed25519::PrivateKey::from_seed(2).public_key();

            // Subscribe to peer sets
            let mut manager = oracle.manager();
            let mut subscription = manager.subscribe().await;

            // Register initial peer set
            manager.track(10, Set::try_from([pk1.clone(), pk2.clone()]).unwrap());
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 10);
            assert_eq!(update.latest.primary.len(), 2);
            assert!(update.latest.secondary.is_empty());
            assert_eq!(update.all.primary.len(), 2);
            assert!(update.all.secondary.is_empty());

            // Register old and repeated peer sets (ignored)
            let pk3 = ed25519::PrivateKey::from_seed(3).public_key();
            manager.track(9, Set::try_from([pk3.clone()]).unwrap());
            manager.track(10, Set::try_from([pk3]).unwrap());

            // Add new peer set
            let pk4 = ed25519::PrivateKey::from_seed(4).public_key();
            manager.track(11, Set::try_from([pk4.clone()]).unwrap());
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 11);
            assert_eq!(update.latest.primary, Set::try_from([pk4.clone()]).unwrap());
            assert!(update.latest.secondary.is_empty());
            assert_eq!(update.all.primary, Set::try_from([pk1, pk2, pk4]).unwrap());
            assert!(update.all.secondary.is_empty());
        });
    }

    /// [`PeerSetUpdate::all`] uses primary-wins across *tracked* indices: a peer who is primary in one
    /// peer set and secondary in another is listed only under `all.primary` (not in `all.secondary`).
    #[test]
    fn test_peer_set_update_all_cross_index_primary_wins() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(3),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            let (network, oracle) = Network::new(context.child("network"), cfg);
            network.start();

            let pk_a = ed25519::PrivateKey::from_seed(21).public_key();
            let pk_b = ed25519::PrivateKey::from_seed(22).public_key();
            // Appears as primary in set 10 and (redundantly) as secondary in set 11.
            let pk_overlap = ed25519::PrivateKey::from_seed(23).public_key();
            // Secondary-only in set 11; should still appear under aggregate secondary.
            let pk_sec = ed25519::PrivateKey::from_seed(24).public_key();

            let mut manager = oracle.manager();
            let mut subscription = manager.subscribe().await;

            manager.track(
                10,
                TrackedPeers::new(
                    Set::try_from([pk_a.clone(), pk_overlap.clone()]).unwrap(),
                    Set::default(),
                ),
            );
            let _ = subscription.recv().await.unwrap();

            manager.track(
                11,
                TrackedPeers::new(
                    Set::try_from([pk_b.clone()]).unwrap(),
                    Set::try_from([pk_overlap.clone(), pk_sec.clone()]).unwrap(),
                ),
            );
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 11);

            assert_eq!(
                update.latest.primary,
                Set::try_from([pk_b.clone()]).unwrap()
            );
            // At index 11 alone, pk_overlap is secondary-only (primary at 11 is pk_b).
            assert!(update.latest.secondary.position(&pk_overlap).is_some());
            assert!(update.latest.secondary.position(&pk_sec).is_some());

            // Across tracked sets: pk_overlap is primary in set 10 -> aggregate lists them only under primary.
            assert!(update.all.primary.position(&pk_a).is_some());
            assert!(update.all.primary.position(&pk_b).is_some());
            assert!(update.all.primary.position(&pk_overlap).is_some());
            assert!(
                update.all.secondary.position(&pk_overlap).is_none(),
                "aggregate secondary must omit peers who have any primary membership"
            );
            assert!(update.all.secondary.position(&pk_sec).is_some());
        });
    }

    /// [`Network::get_next_socket`] hands out the current address then advances port, wrapping IPv4 and port at boundaries.
    #[test]
    fn test_get_next_socket() {
        let cfg = Config {
            max_size: MAX_MESSAGE_SIZE,
            max_peers_per_set: NZUsize!(1),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(1),
        };
        let runner = deterministic::Runner::default();

        runner.start(|context| async move {
            type PublicKey = ed25519::PublicKey;
            let (mut network, _) =
                Network::<deterministic::Context, PublicKey>::new(context.child("network"), cfg);

            // Test that the next socket address is incremented correctly
            let mut original = network.next_addr;
            let next = network.get_next_socket();
            assert_eq!(next, original);
            let next = network.get_next_socket();
            original.set_port(1);
            assert_eq!(next, original);

            // Test that the port number overflows correctly
            let max_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(255, 0, 255, 255)), 65535);
            network.next_addr = max_addr;
            let next = network.get_next_socket();
            assert_eq!(next, max_addr);
            let next = network.get_next_socket();
            assert_eq!(
                next,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(255, 1, 0, 0)), 0)
            );
        });
    }

    /// Many sequential sends to one recipient arrive in order when symmetric per-link bandwidth limits apply.
    #[test]
    fn test_fifo_burst_same_recipient() {
        let cfg = Config {
            max_size: MAX_MESSAGE_SIZE,
            max_peers_per_set: NZUsize!(2),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(3),
        };
        let runner = deterministic::Runner::default();

        runner.start(|context| async move {
            let (network, oracle) = Network::new(context.child("network"), cfg);
            let network_handle = network.start();

            let sender_pk = ed25519::PrivateKey::from_seed(10).public_key();
            let recipient_pk = ed25519::PrivateKey::from_seed(11).public_key();

            let mut manager = oracle.manager();
            manager.track(
                0,
                Set::try_from([sender_pk.clone(), recipient_pk.clone()]).unwrap(),
            );
            let (mut sender, _sender_recv) = oracle
                .control(sender_pk.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_sender2, mut receiver) = oracle
                .control(recipient_pk.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            oracle
                .limit_bandwidth(sender_pk.clone(), Some(5_000), None)
                .await
                .unwrap();
            oracle
                .limit_bandwidth(recipient_pk.clone(), None, Some(5_000))
                .await
                .unwrap();

            oracle
                .add_link(
                    sender_pk.clone(),
                    recipient_pk.clone(),
                    ingress::Link {
                        latency: Duration::from_millis(0),
                        jitter: Duration::from_millis(0),
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            const COUNT: usize = 50;
            let mut expected = Vec::with_capacity(COUNT);
            for i in 0..COUNT {
                let msg = vec![i as u8; 64];
                sender.send(Recipients::One(recipient_pk.clone()), msg.clone(), false);
                expected.push(msg);
            }

            for expected_msg in expected {
                let (_pk, bytes) = receiver.recv().await.unwrap();
                assert_eq!(bytes, expected_msg.as_slice());
            }

            drop(oracle);
            drop(sender);
            network_handle.abort();
        });
    }

    /// [`Recipients::All`] to two links shares the sender cap: both deliveries are delayed in line with the shared bandwidth model,
    /// not delivered back-to-back.
    #[test]
    fn test_broadcast_respects_transmit_latency() {
        let cfg = Config {
            max_size: MAX_MESSAGE_SIZE,
            max_peers_per_set: NZUsize!(3),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(3),
        };
        let runner = deterministic::Runner::default();

        runner.start(|context| async move {
            let (network, oracle) = Network::new(context.child("network"), cfg);
            let network_handle = network.start();

            let sender_pk = ed25519::PrivateKey::from_seed(42).public_key();
            let recipient_a = ed25519::PrivateKey::from_seed(43).public_key();
            let recipient_b = ed25519::PrivateKey::from_seed(44).public_key();

            let mut manager = oracle.manager();
            manager.track(
                0,
                Set::try_from([sender_pk.clone(), recipient_a.clone(), recipient_b.clone()])
                    .unwrap(),
            );
            let (mut sender, _recv_sender) = oracle
                .control(sender_pk.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_sender2, mut recv_a) = oracle
                .control(recipient_a.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_sender3, mut recv_b) = oracle
                .control(recipient_b.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            oracle
                .limit_bandwidth(sender_pk.clone(), Some(1_000), None)
                .await
                .unwrap();
            oracle
                .limit_bandwidth(recipient_a.clone(), None, Some(1_000))
                .await
                .unwrap();
            oracle
                .limit_bandwidth(recipient_b.clone(), None, Some(1_000))
                .await
                .unwrap();

            let link = ingress::Link {
                latency: Duration::from_millis(0),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(sender_pk.clone(), recipient_a.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(sender_pk.clone(), recipient_b.clone(), link)
                .await
                .unwrap();

            let big_msg = vec![7u8; 10_000];
            let start = send_when_ready(
                &context,
                &mut sender,
                Recipients::All,
                2,
                big_msg.clone(),
                false,
            )
            .await;

            let (_pk, received_a) = recv_a.recv().await.unwrap();
            assert_eq!(received_a, big_msg.as_slice());
            let elapsed_a = context.current().duration_since(start).unwrap();
            assert!(elapsed_a >= Duration::from_secs(20));

            let (_pk, received_b) = recv_b.recv().await.unwrap();
            assert_eq!(received_b, big_msg.as_slice());
            let elapsed_b = context.current().duration_since(start).unwrap();
            assert!(elapsed_b >= Duration::from_secs(20));

            // Because bandwidth is shared, the two messages should take about the same time
            assert!(elapsed_a.abs_diff(elapsed_b) <= Duration::from_secs(1));

            drop(oracle);
            drop(sender);
            network_handle.abort();
        });
    }

    /// A peer listed in both primary and secondary appears only in [`PeerSetUpdate::latest`] primary; aggregate secondary omits
    /// primary keys. [`Recipients::All`] from another peer lists the overlap peer once and still reaches secondary-only peers.
    #[test]
    fn test_overlapping_primary_secondary_no_duplicate_recipients() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(3),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            let (network, oracle) = Network::new(context.child("network"), cfg);
            network.start();

            let pk1 = ed25519::PrivateKey::from_seed(1).public_key();
            let pk2 = ed25519::PrivateKey::from_seed(2).public_key();
            let pk3 = ed25519::PrivateKey::from_seed(3).public_key();

            let mut manager = oracle.manager();
            manager.track(
                0,
                TrackedPeers::new(
                    Set::try_from([pk1.clone(), pk2.clone()]).unwrap(),
                    Set::try_from([pk2.clone(), pk3.clone()]).unwrap(),
                ),
            );

            let mut updates = manager.subscribe().await;
            let update = updates.recv().await.unwrap();
            assert_eq!(update.index, 0);
            assert!(update.latest.primary.position(&pk2).is_some());
            assert!(
                update.latest.secondary.position(&pk2).is_none(),
                "overlap peer must not appear in latest.secondary"
            );
            assert!(update.latest.secondary.position(&pk3).is_some());
            assert!(update.all.primary.position(&pk2).is_some());
            assert!(
                update.all.secondary.position(&pk2).is_none(),
                "aggregate secondary must not list peers who are primary"
            );
            assert!(update.all.secondary.position(&pk3).is_some());

            let link = ingress::Link {
                latency: Duration::from_millis(1),
                jitter: Duration::ZERO,
                success_rate: probability!(1.0),
            };
            for (a, b) in [(&pk1, &pk2), (&pk1, &pk3), (&pk2, &pk3)] {
                oracle
                    .add_link(a.clone(), b.clone(), link.clone())
                    .await
                    .unwrap();
            }

            let (mut sender1, _) = oracle
                .control(pk1.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut recv2) = oracle
                .control(pk2.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut recv3) = oracle
                .control(pk3.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            let msg = vec![42u8; 10];
            let sent_to = sender1.send(Recipients::All, msg.clone(), true);

            let pk2_count = sent_to.iter().filter(|pk| *pk == &pk2).count();
            assert_eq!(pk2_count, 1, "pk2 received duplicate sends");
            assert!(sent_to.iter().any(|pk| pk == &pk3));

            context.sleep(Duration::from_millis(10)).await;
            let (from2, data2) = recv2.recv().await.unwrap();
            assert_eq!(from2, pk1);
            assert_eq!(data2, msg.as_slice());
            let (from3, data3) = recv3.recv().await.unwrap();
            assert_eq!(from3, pk1);
            assert_eq!(data3, msg.as_slice());
            assert!(recv2.recv().now_or_never().is_none());
        });
    }

    /// A peer can be demoted from primary to secondary across tracked peer set indices.
    /// After the old primary-containing set is evicted, the peer is purely secondary.
    #[test]
    fn test_demotion_from_primary_to_secondary() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: 1024,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(2),
            };
            let (network, oracle) = Network::new(context.child("network"), cfg);
            network.start();

            let pk_x = ed25519::PrivateKey::from_seed(1).public_key();
            let pk_y = ed25519::PrivateKey::from_seed(2).public_key();

            let mut manager = oracle.manager();
            let mut sub = manager.subscribe().await;

            // Index 0: X is primary, Y is secondary.
            manager.track(
                0,
                TrackedPeers::new(
                    Set::try_from([pk_x.clone()]).unwrap(),
                    Set::try_from([pk_y.clone()]).unwrap(),
                ),
            );

            let update = sub.recv().await.unwrap();
            assert!(update.all.primary.position(&pk_x).is_some());
            assert!(update.all.secondary.position(&pk_y).is_some());

            // Index 1: X is demoted to secondary, Y is promoted to primary.
            manager.track(
                1,
                TrackedPeers::new(
                    Set::try_from([pk_y.clone()]).unwrap(),
                    Set::try_from([pk_x.clone()]).unwrap(),
                ),
            );

            // Both indices retained: both peers are primary somewhere -> aggregate primary.
            let update = sub.recv().await.unwrap();
            assert!(update.all.primary.position(&pk_x).is_some());
            assert!(update.all.primary.position(&pk_y).is_some());
            assert!(update.all.secondary.is_empty());

            // Index 2: same as index 1. Evicts index 0.
            manager.track(
                2,
                TrackedPeers::new(
                    Set::try_from([pk_y.clone()]).unwrap(),
                    Set::try_from([pk_x.clone()]).unwrap(),
                ),
            );

            // Index 0 evicted. X is now purely secondary.
            let update = sub.recv().await.unwrap();
            assert!(update.all.primary.position(&pk_y).is_some());
            assert!(update.all.secondary.position(&pk_x).is_some());
            assert!(update.all.primary.position(&pk_x).is_none());
        });
    }

    /// After advancing tracked peer sets, secondaries from an older snapshot remain addressable until evicted from history:
    /// a new primary can still reach them, while a newer-only primary does not receive messages intended for that tracked secondary view.
    #[test]
    fn test_secondary_sets_remain_until_eviction() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: MAX_MESSAGE_SIZE,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(2),
            };
            let (network, oracle) = Network::new(context.child("network"), cfg);
            network.start();

            let primary_0 = ed25519::PrivateKey::from_seed(1).public_key();
            let primary_1 = ed25519::PrivateKey::from_seed(2).public_key();
            let primary_2 = ed25519::PrivateKey::from_seed(3).public_key();
            let secondary_0 = ed25519::PrivateKey::from_seed(4).public_key();
            let secondary_1 = ed25519::PrivateKey::from_seed(5).public_key();

            let mut manager = oracle.manager();
            manager.track(
                0,
                TrackedPeers::new(
                    Set::try_from([primary_0.clone()]).unwrap(),
                    Set::try_from([secondary_0.clone()]).unwrap(),
                ),
            );
            manager.track(
                1,
                TrackedPeers::new(
                    Set::try_from([primary_1.clone()]).unwrap(),
                    Set::try_from([secondary_1.clone()]).unwrap(),
                ),
            );

            let link = ingress::Link {
                latency: Duration::from_millis(1),
                jitter: Duration::ZERO,
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(primary_1.clone(), secondary_0.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(primary_1.clone(), secondary_1.clone(), link.clone())
                .await
                .unwrap();

            let (mut sender_1, _) = oracle
                .control(primary_1.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut receiver_0) = oracle
                .control(secondary_0.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut receiver_1) = oracle
                .control(secondary_1.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            let msg_1 = vec![1u8; 8];
            sender_1.send(
                Recipients::Some(vec![secondary_0.clone(), secondary_1.clone()]),
                msg_1.clone(),
                true,
            );
            assert_eq!(receiver_0.recv().await.unwrap().1, msg_1.as_slice());
            assert_eq!(receiver_1.recv().await.unwrap().1, msg_1.as_slice());

            crate::Manager::track(
                &mut manager,
                2,
                TrackedPeers::primary([primary_2.clone()].try_into().unwrap()),
            );
            oracle
                .add_link(primary_2.clone(), secondary_0.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(primary_2.clone(), secondary_1.clone(), link)
                .await
                .unwrap();

            let (mut sender_2, _) = oracle
                .control(primary_2)
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            let msg_2 = vec![2u8; 8];
            sender_2.send(
                Recipients::Some(vec![secondary_0.clone(), secondary_1.clone()]),
                msg_2.clone(),
                true,
            );
            assert!(receiver_0.recv().now_or_never().is_none());
            assert_eq!(receiver_1.recv().await.unwrap().1, msg_2.as_slice());
        });
    }
}
