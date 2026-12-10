use super::{Metadata, Reservation, bit_set::BitSet, metrics::Metrics, record::Record};
use crate::{
    Ingress, PeerSetUpdate, TrackedPeers,
    authenticated::{
        Pairs, Suite,
        dialing::{
            ConnectResult, Decision, DialStatus, Dialable, Local, Pair, ReserveResult, Slot,
            Status, Teardown, earliest, remember,
        },
        discovery::{
            actors::tracker::ingress::Releaser,
            types::{self, Info},
        },
    },
    utils::PeerSetsAtIndex as PeerSetsAtIndexBase,
};
use commonware_cryptography::PublicKey;
use commonware_runtime::{Clock, Metrics as RuntimeMetrics, Spawner, telemetry::metrics::GaugeExt};
use commonware_utils::{
    PrioritySet, SystemTimeExt,
    ordered::{Map as OrderedMap, Set as OrderedSet},
};
use rand::{Rng, seq::IteratorRandom};
use std::{
    collections::{BTreeMap, HashMap},
    num::NonZeroUsize,
    ops::Deref,
    time::{Duration, SystemTime},
};
use tracing::{debug, warn};

/// Primary [`BitSet`] and secondary ordered [`OrderedSet`] at one peer set index.
type PeerSetsAtIndex<C> = PeerSetsAtIndexBase<BitSet<C>, OrderedSet<C>>;

/// Configuration for the [Directory].
pub struct Config {
    /// Whether private IPs are connectable.
    pub allow_private_ips: bool,

    /// Whether DNS-based ingress addresses are allowed.
    pub allow_dns: bool,

    /// The maximum number of peer sets to track.
    pub max_sets: NonZeroUsize,

    /// The minimum number of times we should fail to dial a peer before attempting to ask other
    /// peers for its peer info again.
    pub dial_fail_limit: usize,

    /// The cooldown between reservations for a given peer.
    pub peer_connection_cooldown: Duration,

    /// Duration after which a blocked peer is allowed to reconnect.
    pub block_duration: Duration,
}

/// Represents a collection of records for all peers.
pub struct Directory<E: Rng + Clock + RuntimeMetrics, C: PublicKey, S> {
    context: E,

    /// Whether private IPs are connectable.
    allow_private_ips: bool,

    /// Whether DNS-based ingress addresses are allowed.
    allow_dns: bool,

    /// The maximum number of peer sets to track.
    max_sets: NonZeroUsize,

    /// The minimum number of times we should fail to dial a peer before attempting to ask other
    /// peers for its peer info again.
    dial_fail_limit: usize,

    /// Duration after which a blocked peer is allowed to reconnect.
    block_duration: Duration,

    /// Minimum duration between reservations for a given peer.
    peer_connection_cooldown: Duration,

    /// The records of all peers.
    peers: HashMap<C, Record<C, S>>,

    /// Primary and secondary peer sets indexed by peer set ID.
    ///
    /// Secondaries do not participate in BitVec knowledge gossip; they are stored as plain
    /// ordered sets (same type as [`TrackedPeers::secondary`]).
    peer_sets: BTreeMap<u64, PeerSetsAtIndex<C>>,

    /// Tracks blocked peers and their unblock time. This is the source of truth for
    /// whether a peer is blocked, persisting even if the peer record is deleted.
    blocked: PrioritySet<C, SystemTime>,

    /// The releaser for the tracker actor.
    releaser: Releaser<C>,

    /// Number of reservations granted. Used as the next reservation ID.
    reservations: u64,

    /// The metrics for the records.
    metrics: Metrics<C>,
}

impl<E: Spawner + Rng + Clock + RuntimeMetrics, C: PublicKey, S: Suite> Directory<E, C, S> {
    /// Create a new set of records using the given bootstrappers and local node information.
    pub fn init(
        context: E,
        bootstrappers: Vec<(C, Ingress, S)>,
        myself: Info<C>,
        cfg: Config,
        releaser: Releaser<C>,
    ) -> Self {
        // Create the list of peers and add the bootstrappers.
        let mut peers = HashMap::new();
        for (peer, ingress, suite) in bootstrappers {
            peers.insert(peer, Record::bootstrapper(ingress, suite));
        }

        // Add myself to the list of peers.
        // Overwrites the entry if myself is also a bootstrapper.
        peers.insert(myself.public_key.clone(), Record::myself(myself));

        // Other initialization.
        let metrics = Metrics::init(&context);
        let _ = metrics.tracked.try_set(peers.len() - 1); // Exclude self

        Self {
            context,
            allow_private_ips: cfg.allow_private_ips,
            allow_dns: cfg.allow_dns,
            max_sets: cfg.max_sets,
            dial_fail_limit: cfg.dial_fail_limit,
            block_duration: cfg.block_duration,
            peer_connection_cooldown: cfg.peer_connection_cooldown,
            peers,
            peer_sets: BTreeMap::new(),
            blocked: PrioritySet::new(),
            releaser,
            reservations: 0,
            metrics,
        }
    }

    /// Releases reservation `id` of a peer.
    ///
    /// Returns `true` if this released the peer's connection, and `false` if it released a
    /// replacement. A replacement left behind becomes the peer's connection.
    pub fn release(&mut self, metadata: Metadata<C>, id: u64) -> bool {
        let peer = metadata.public_key();
        let Some(record) = self.peers.get_mut(peer) else {
            return false;
        };
        self.metrics.reserved.dec();
        if !record.release(id, matches!(metadata, Metadata::Dialer(..))) {
            // A replacement taken by the dialer did not become the peer's connection.
            if matches!(metadata, Metadata::Dialer(..)) {
                self.metrics
                    .replacement_failures
                    .get_or_create_by(peer)
                    .inc();
            }
            return false;
        }
        let replaced = record.status() == Status::Active;
        if !replaced {
            self.metrics.connected.remove_by(peer);
        }

        // If the reservation was taken by the dialer, record the failure. A connection that a
        // connected replacement took over from did not fail.
        if let Metadata::Dialer(_, ingress) = &metadata
            && !replaced
        {
            record.dial_failure(ingress);
        }

        // We may have to update the primary sets.
        let want = record.want(self.dial_fail_limit);
        for entry in self.peer_sets.values_mut() {
            entry.primary.update(peer, !want);
        }
        self.delete_if_needed(peer);
        true
    }

    /// Returns which of the peer's connections reservation `id` holds, or `None` if the peer
    /// does not hold it.
    pub fn slot(&self, peer: &C, id: u64) -> Option<Slot> {
        self.peers.get(peer)?.slot(id)
    }

    /// Returns whether the peer's session and replacement must be closed because the peer is
    /// blocked or not tracked, or because the connection is stale.
    pub fn teardown(&self, peer: &C) -> Teardown {
        if self.is_blocked(peer) {
            return Teardown::ALL;
        }
        self.peers.get(peer).map_or(Teardown::ALL, Record::teardown)
    }

    /// Returns the suites of the local node, which the pairs to reach a peer under are built
    /// from.
    fn local(&self) -> Local<'_, S> {
        let own = self
            .peers
            .get(&self.myself.name)
            .map_or(&[][..], |record| record.registered());
        Local::new(own, &self.last, self.pairs)
    }

    /// Marks the reserved connection of a peer as connected under the own suite `own` its
    /// handshake used.
    ///
    /// Returns [ConnectResult::Replacement] if the peer was already connected. The new
    /// connection then replaces the old one once the old one is released. Returns
    /// [ConnectResult::Rejected] if the peer is no longer accepted under the peer suite of the
    /// reservation. A replacement is not ranked again: it was judged when it was reserved, and
    /// the listener switches to it without hearing from the dialer again
    /// ([Sessions::connect](crate::authenticated::dialing::Sessions::connect)).
    ///
    /// # Panics
    ///
    /// Panics if the peer has no record or if the peer has no reserved connection.
    pub fn connect(&mut self, peer: &C, dialer: bool) -> ConnectResult {
        let record = self.peers.get_mut(peer).unwrap();
        let result = record.connect(own);
        if result == ConnectResult::Rejected {
            return result;
        }
        if dialer {
            record.dial_success();
        }
        if result == ConnectResult::Session {
            let _ = self
                .metrics
                .connected
                .get_or_create_by(peer)
                .try_set(self.context.current().epoch_millis());
        }

        // We may have to update the primary sets.
        let want = record.want(self.dial_fail_limit);
        for entry in self.peer_sets.values_mut() {
            entry.primary.update(peer, !want);
        }
        result
    }

    /// Using a list of (already-validated) peer information, update the records.
    pub fn update_peers(&mut self, infos: Vec<types::Info<C>>) {
        for info in infos {
            // Update peer address
            //
            // It is not safe to rate limit how many times this can happen
            // over some interval because a malicious peer may just replay
            // old IPs to prevent us from propagating a new one.
            let peer = info.public_key.clone();
            let Some(record) = self.peers.get_mut(&peer) else {
                continue;
            };
            if !record.update(info) {
                continue;
            }
            self.metrics.updates.get_or_create_by(&peer).inc();

            // We may have to update the primary sets.
            let want = record.want(self.dial_fail_limit);
            for entry in self.peer_sets.values_mut() {
                entry.primary.update(&peer, !want);
            }
            debug!(?peer, "updated peer record");
        }
    }

    /// Track new primary and secondary peer sets for the given index, with the suite each
    /// registers for its peers.
    ///
    /// Returns peers that are no longer eligible after this update, or that are connected under
    /// a suite they are no longer accepted under. Callers that hold live connection handles
    /// should disconnect them.
    ///
    /// Returns `None` if the index is invalid.
    pub fn track(
        &mut self,
        index: u64,
        peers: TrackedPeers<OrderedMap<C, S>>,
    ) -> Option<OrderedSet<C>> {
        // Check if peer set already exists
        if self.peer_sets.contains_key(&index) {
            warn!(index, "peer set already exists");
            return None;
        }

        // Ensure that peer set is monotonically increasing
        if let Some((last, _)) = self.peer_sets.last_key_value()
            && index <= *last
        {
            warn!(?index, ?last, "index must monotonically increase");
            return None;
        }

        // Peers in both primary and secondary are stored as primary only.
        let secondary_deduped: OrderedSet<C> = OrderedSet::from_iter_dedup(
            peers
                .secondary
                .iter()
                .filter(|s| peers.primary.position(s).is_none())
                .cloned(),
        );

        // Track each primary in `self.peers`, then set the BitVec knowledge slot by index.
        let mut kill_peers = Vec::new();
        let mut primary_set = BitSet::new(peers.primary.keys().clone());
        for i in 0..primary_set.len() {
            let primary = primary_set[i].clone();
            let suite = peers.primary.get_value(&primary).unwrap().clone();
            let record = self.peers.entry(primary.clone()).or_insert_with(|| {
                self.metrics.tracked.inc();
                Record::unknown()
            });
            record.register(index, suite);
            if record.needs_teardown() {
                kill_peers.push(primary);
            }
            record.increment_primary();
            assert!(
                primary_set.update_at(i, !record.want(self.dial_fail_limit)),
                "index in 0..primary_set.len() must map to a knowledge bit"
            );
        }

        // Create and store new secondary peer set.
        for secondary in secondary_deduped.iter() {
            let suite = peers.secondary.get_value(secondary).unwrap().clone();
            let record = self.peers.entry(secondary.clone()).or_insert_with(|| {
                self.metrics.tracked.inc();
                Record::unknown()
            });
            record.register(index, suite);
            if record.needs_teardown() {
                kill_peers.push(secondary.clone());
            }
            record.increment_secondary();
        }
        self.peer_sets.insert(
            index,
            PeerSetsAtIndex {
                primary: primary_set,
                secondary: secondary_deduped,
            },
        );

        // Remove oldest tracked peer sets if necessary.
        while self.peer_sets.len() > self.max_sets.get() {
            let (index, sets) = self.peer_sets.pop_first().unwrap();
            debug!(index, "removed oldest tracked peer sets");
            sets.primary.into_iter().for_each(|primary| {
                let record = self.peers.get_mut(primary).unwrap();
                record.decrement_primary();
                record.unregister(index);
                self.queue_if_needs_teardown(primary, &mut kill_peers);
            });
            sets.secondary.iter().for_each(|secondary| {
                let record = self.peers.get_mut(secondary).unwrap();
                record.decrement_secondary();
                record.unregister(index);
                self.queue_if_needs_teardown(secondary, &mut kill_peers);
            });
        }

        Some(OrderedSet::from_iter_dedup(kill_peers))
    }

    /// Gets the peer set (primary and secondary) at the given index.
    pub fn get_peer_set(&self, index: u64) -> Option<TrackedPeers<OrderedSet<C>>> {
        let entry = self.peer_sets.get(&index)?;
        Some(TrackedPeers::new(
            entry.primary.deref().clone(),
            entry.secondary.clone(),
        ))
    }

    /// Returns the latest peer set index.
    pub fn latest_set_index(&self) -> Option<u64> {
        self.peer_sets.keys().last().copied()
    }

    /// Returns a [`PeerSetUpdate`] for the latest peer set (by id), if any.
    pub fn latest_update(&self) -> Option<PeerSetUpdate<C>> {
        let index = self.latest_set_index()?;
        Some(PeerSetUpdate {
            index,
            latest: self.get_peer_set(index).unwrap(),
            all: self.all(),
        })
    }

    /// Attempt to reserve a peer for the dialer.
    ///
    /// Returns the reservation with the suite to dial the peer under. A peer connected under
    /// another suite is dialed again to replace that connection. Returns `None` if the peer
    /// is no longer dialable or cannot be reserved. The dialer works from a [Self::dialable]
    /// snapshot that may predate changes to the peer's record.
    pub fn dial(&mut self, peer: &C) -> Option<(Reservation<C>, S)> {
        let record = self.peers.get(peer)?;

        // Only an unavailable peer is refused here because the reservation enforces the cooldown.
        let now = self.context.current();
        if record.dialable(now, self.allow_private_ips, self.allow_dns) == DialStatus::Unavailable {
            return None;
        }
        let ingress = record.ingress()?.clone();
        let reservation =
            self.reserve(Metadata::Dialer(peer.clone(), ingress), pair.clone(), None)?;
        Some((reservation, pair))
    }

    /// Attempt to reserve a peer for the listener after a handshake under `pair`, which the
    /// listener answered under `decision` ([Self::acceptable]).
    ///
    /// Returns `Some` on success, `None` otherwise.
    pub fn listen(&mut self, peer: &C, suite: S) -> Option<Reservation<C>> {
        // Re-check the suite when reserving. The handshake's earlier acceptability check may be
        // stale if the suite was evicted. The reservation enforces the cooldown and counts a
        // reservation it turns down for it.
        if !self.peers.get(peer)?.open().contains(&suite) {
            return None;
        }
        self.reserve(Metadata::Listener(peer.clone()), suite)
    }

    /// Returns a [types::BitVec] for a random peer set.
    pub fn get_random_bit_vec(&mut self) -> Option<types::BitVec> {
        let (&index, entry) = self.peer_sets.iter().choose(&mut self.context)?;
        Some(types::BitVec {
            index,
            bits: entry.primary.knowledge(),
        })
    }

    /// Returns `true` if the peer is actively blocked (entry exists and has not expired).
    fn is_blocked(&self, peer: &C) -> bool {
        self.blocked
            .get(peer)
            .is_some_and(|t| t > self.context.current())
    }

    /// Attempt to block a peer for the configured duration, updating the metrics accordingly.
    ///
    /// Peers can be blocked even if they don't have a record yet. The block will be applied
    /// when they are later added to a peer set.
    ///
    /// Returns `true` if the peer was newly blocked.
    pub fn block(&mut self, peer: &C) -> bool {
        // Already blocked
        if self.is_blocked(peer) {
            return false;
        }

        // If record exists, check if it's blockable
        if let Some(record) = self.peers.get(peer)
            && !record.is_blockable()
        {
            return false;
        }

        let blocked_until = self
            .context
            .current()
            .saturating_add_ext(self.block_duration);
        self.blocked.put(peer.clone(), blocked_until);
        let _ = self
            .metrics
            .blocked
            .get_or_create_by(peer)
            .try_set(blocked_until.epoch_millis());
        true
    }

    /// Returns all peers across all tracked peer sets.
    ///
    /// Same overlap rule as each stored set and as [`crate::Provider::subscribe`] documents for
    /// [`PeerSetUpdate::all`]: a peer with any primary membership is listed only under `primary`,
    /// even if they also appear as secondary in another tracked set.
    pub fn all(&self) -> TrackedPeers<OrderedSet<C>> {
        let mut primary = Vec::new();
        let mut secondary = Vec::new();
        for (k, record) in &self.peers {
            if record.primary_sets() > 0 {
                primary.push(k.clone());
            } else if record.secondary_sets() > 0 {
                secondary.push(k.clone());
            }
        }
        TrackedPeers::new(
            OrderedSet::from_iter_dedup(primary),
            OrderedSet::from_iter_dedup(secondary),
        )
    }

    /// Returns the sharable information for a given peer.
    pub fn info(&self, peer: &C) -> Option<Info<C>> {
        self.peers.get(peer).and_then(|r| r.sharable())
    }

    /// Returns all available peer information for a given bit vector.
    ///
    /// Returns `None` if the bit vector is malformed.
    pub fn infos(&self, bit_vec: &types::BitVec) -> Option<Vec<types::Info<C>>> {
        let Some(entry) = self.peer_sets.get(&bit_vec.index) else {
            // Don't consider unknown indices as errors, just ignore them.
            debug!(index = bit_vec.index, "requested peer set not found");
            return Some(vec![]);
        };

        // Ensure that the bit vector is the same size as the peer set
        if bit_vec.bits.len() != entry.primary.len() as u64 {
            debug!(
                index = bit_vec.index,
                expected = entry.primary.len(),
                actual = bit_vec.bits.len(),
                "bit vector length mismatch"
            );
            return None;
        }

        // Compile peers to send
        let peers: Vec<_> = bit_vec
            .bits
            .iter()
            .enumerate()
            .filter_map(|(i, b)| {
                let peer = (!b).then_some(&entry.primary[i])?; // Only consider peers that the requester wants
                let info = self.peers.get(peer).and_then(|r| r.sharable());
                // We may have information signed over a timestamp greater than the current time,
                // but within our synchrony bound. Avoid sharing this information as it could get us
                // blocked by other peers due to clock skew. Consider timestamps earlier than the
                // current time to be safe enough to share.
                info.filter(|i| i.timestamp <= self.context.current().epoch_millis())
            })
            .collect();

        Some(peers)
    }

    /// Returns true if the peer is eligible for connection.
    ///
    /// A peer is eligible if it is in a peer set (or is persistent), not blocked, and not ourselves.
    pub fn eligible(&self, peer: &C) -> bool {
        !self.is_blocked(peer) && self.peers.get(peer).is_some_and(|r| r.eligible())
    }

    /// Returns dialable peers and the next time another peer may become dialable.
    pub fn dialable(&self) -> Dialable<C> {
        let now = self.context.current();
        let mut next_query_at: Option<SystemTime> = None;
        let mut peers = Vec::new();
        for (peer, record) in &self.peers {
            if let Some(blocked_until) = self.blocked.get(peer).filter(|t| *t > now) {
                next_query_at = earliest(next_query_at, blocked_until);
                continue;
            }
            match record.dialable(now, self.allow_private_ips, self.allow_dns) {
                DialStatus::Now => peers.push(peer.clone()),
                DialStatus::After(t) => {
                    next_query_at = earliest(next_query_at, t);
                }
                DialStatus::Unavailable => {}
            }
        }
        peers.sort();

        Dialable {
            peers,
            next_query_at,
        }
    }

    /// Returns what the listener is told for a claim of this peer: the pairs to accept a
    /// connection under, most preferred first, each a suite the peer authenticates under with
    /// the own suite it must dial, or `None` for any key the local node holds. No pair is
    /// admitted if the peer is not acceptable (we cannot accept an incoming connection from
    /// them).
    ///
    /// A claim is not authenticated, so this borrows the directory and writes nothing. The
    /// listener keeps the decision with its handshake and hands it back with its reservation
    /// ([Self::listen]):
    ///
    /// ```text
    ///   claim of P          acceptable(&self) -> Decision        nothing written
    ///   handshake proves P  listen(.., pair, &Decision)          reserves under the decision
    /// ```
    ///
    /// If a claim wrote state, a party that only sends the name of a peer could keep the real
    /// peer from connecting, or undo the decision taken for a handshake of that peer while it
    /// runs.
    ///
    /// A connected peer is accepted again only under a suite preferred over the one its
    /// connection runs under, to replace that connection, and not under a suite that must wait
    /// for the cooldown ([Record::cooling]).
    pub fn acceptable(&self, peer: &C) -> Vec<S> {
        if self.is_blocked(peer) {
            return refused;
        }
        let now = self.context.current();
        self.peers
            .get(peer)
            .filter(|record| record.eligible())
            .map_or(refused, |record| record.decide(now, &self.local()))
    }

    /// Returns the peers that are currently blocked.
    pub fn blocked_peers(&self) -> OrderedSet<C> {
        let now = self.context.current();
        OrderedSet::from_iter_dedup(
            self.blocked
                .iter()
                .filter(|(_, until)| **until > now)
                .map(|(peer, _)| peer.clone()),
        )
    }

    /// Unblock all peers whose block has expired.
    ///
    /// Returns `true` if any peers were unblocked.
    pub fn unblock_expired(&mut self) -> bool {
        let now = self.context.current();
        let mut any_unblocked = false;
        while let Some((_, &blocked_until)) = self.blocked.peek() {
            if blocked_until > now {
                break;
            }
            let (peer, _) = self.blocked.pop().unwrap();
            debug!(?peer, "unblocked peer");
            self.metrics.blocked.remove_by(&peer);
            any_unblocked = true;
        }

        any_unblocked
    }

    /// Waits until the next blocked peer should be unblocked.
    ///
    /// If no peers are blocked, this will never complete.
    pub async fn wait_for_unblock(&self) {
        match self.blocked.peek() {
            Some((_, &time)) => self.context.sleep_until(time).await,
            None => futures::future::pending().await,
        }
    }

    /// Returns the number of currently blocked peers.
    #[cfg(test)]
    pub fn blocked(&self) -> usize {
        self.blocked.len()
    }

    /// Attempt to reserve a peer.
    ///
    /// Returns `Some(Reservation)` if the peer was successfully reserved, `None` otherwise.
    fn reserve(&mut self, metadata: Metadata<C>, suite: S) -> Option<Reservation<C>> {
        let peer = metadata.public_key();

        // Not reservable (must be in a peer set)
        if !self.eligible(peer) {
            return None;
        }

        // Reserve
        let record = self.peers.get_mut(peer).unwrap();
        let id = self.reservations;
        match record.reserve(
            &mut self.context,
            self.peer_connection_cooldown,
            id,
            pair,
            decision,
        ) {
            ReserveResult::Reserved => {
                self.reservations += 1;
                self.metrics.reserved.inc();
                Some(Reservation::new(metadata, id, self.releaser.clone()))
            }
            ReserveResult::RateLimited => {
                self.metrics.limits.get_or_create_by(peer).inc();
                None
            }
            ReserveResult::Unavailable => None,
        }
    }

    /// Queue connection state for teardown if it is no longer valid, then delete inert records.
    ///
    /// Active peers need a kill signal. Reserved peers may not have registered a mailbox yet; in
    /// that case the actor kill path is a no-op and later Connect rejection or reservation release
    /// completes cleanup.
    fn queue_if_needs_teardown(&mut self, peer: &C, kill_peers: &mut Vec<C>) {
        if self
            .peers
            .get(peer)
            .is_some_and(|record| record.needs_teardown())
        {
            kill_peers.push(peer.clone());
        }
        self.delete_if_needed(peer);
    }

    /// Attempt to delete a record.
    fn delete_if_needed(&mut self, peer: &C) {
        let Some(record) = self.peers.get(peer) else {
            return;
        };
        if !record.deletable() {
            return;
        }

        // We don't decrement the blocked metric here because the block
        // persists in PrioritySet even after the record is deleted. The metric
        // is decremented in unblock_expired when the block actually expires.
        self.peers.remove(peer);
        self.metrics.tracked.dec();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticated::discovery::{actors::tracker::ingress, types};
    use commonware_actor::mailbox;
    use commonware_cryptography::{Signer, secp256r1::standard::PrivateKey};
    use commonware_runtime::{Clock, Runner, Supervisor as _, deterministic};
    use commonware_utils::{
        NZUsize, SystemTimeExt, TryCollect,
        bitmap::BitMap,
        hostname,
        ordered::{Map, Set as OrderedSet},
    };
    use std::net::SocketAddr;

    const NAMESPACE: &[u8] = b"test";

    fn test_socket() -> SocketAddr {
        SocketAddr::from(([8, 8, 8, 8], 8080))
    }

    fn create_info<S>(signer: &S, socket: SocketAddr, timestamp: u64) -> types::Info<S::PublicKey>
    where
        S: commonware_cryptography::Signer,
    {
        types::Info::sign(
            signer.public_key(),
            NAMESPACE,
            socket,
            timestamp,
            |namespace, message| signer.sign(namespace, message),
        )
    }

    fn metric_value(metrics: &str, name: &str, peer: &str) -> Option<i64> {
        metrics
            .lines()
            .find(|line| line.starts_with(&format!("{name}{{peer=\"{peer}\"}} ")))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|value| value.parse::<i64>().ok())
    }

    fn new_releaser<C: commonware_cryptography::PublicKey>(
        metrics: impl commonware_runtime::Metrics,
    ) -> Releaser<C, S> {
        let (tx, _rx) = mailbox::new::<ingress::Message<C, S>>(metrics, NZUsize!(1024));
        Releaser::new(tx)
    }

    #[test]
    fn test_track_kills_connected_peer_removed_from_sets() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(1),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration: Duration::from_secs(100),
        };

        let peer_1 = PrivateKey::from_seed(1).public_key();
        let peer_2 = PrivateKey::from_seed(2).public_key();

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            let set_0: OrderedSet<_> = [peer_1.clone()].into_iter().try_collect().unwrap();
            directory.track(0, set_0.unit()).unwrap();
            let reservation = directory
                .accept(&peer_1, inbound(()))
                .expect("peer must reserve");
            directory.connect(&peer_1, (), false);

            let set_1: OrderedSet<_> = [peer_2.clone()].into_iter().try_collect().unwrap();
            let kill_peers = directory.track(1, set_1.unit()).unwrap();

            let expected: OrderedSet<_> = [peer_1.clone()].into_iter().try_collect().unwrap();
            assert_eq!(kill_peers, expected);
            let record = directory.peers.get(&peer_1).unwrap();
            assert!(!record.deletable());
            directory.release(reservation.metadata().clone(), reservation.id());
            assert!(!directory.peers.contains_key(&peer_1));
            assert_eq!(reservation.metadata().public_key(), &peer_1);
        });
    }

    #[test]
    fn test_block_myself_no_panic_on_expiry() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_pk = signer.public_key();
        let my_info = create_info(&signer, test_socket(), 100);
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // Blocking myself should be ignored (Myself is unblockable)
            directory.block(&my_pk);

            // Metrics should not have an entry for myself
            assert!(
                directory.metrics.blocked.get_by(&my_pk).is_none(),
                "Blocking myself should not create metric entry"
            );

            // No peers should be blocked
            assert_eq!(directory.blocked(), 0, "No peers should be blocked");

            // Advance time past block duration
            context.sleep(block_duration + Duration::from_secs(1)).await;

            // unblock_expired should not panic
            directory.unblock_expired();
        });
    }

    #[test]
    fn test_secondary_sets_remain_until_eviction() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(2),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration: Duration::from_secs(100),
        };
        let primary_0 = PrivateKey::from_seed(1).public_key();
        let primary_1 = PrivateKey::from_seed(2).public_key();
        let primary_2 = PrivateKey::from_seed(3).public_key();
        let secondary_0 = PrivateKey::from_seed(4).public_key();
        let secondary_1 = PrivateKey::from_seed(5).public_key();

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory =
                Directory::<_, _, ()>::init(context, vec![], my_info, config, releaser);

            assert!(
                directory
                    .track(
                        0,
                        TrackedPeers::new(
                            OrderedSet::try_from([primary_0]).unwrap(),
                            OrderedSet::try_from([secondary_0.clone()]).unwrap(),
                        )
                        .unit(),
                    )
                    .is_some()
            );
            assert!(directory.eligible(&secondary_0));

            assert!(
                directory
                    .track(
                        1,
                        TrackedPeers::new(
                            OrderedSet::try_from([primary_1]).unwrap(),
                            OrderedSet::try_from([secondary_1.clone()]).unwrap(),
                        )
                        .unit(),
                    )
                    .is_some()
            );
            assert!(directory.eligible(&secondary_0));
            assert!(directory.eligible(&secondary_1));

            assert!(
                directory
                    .track(2, OrderedSet::try_from([primary_2]).unwrap().unit(),)
                    .is_some()
            );
            assert!(!directory.peers.contains_key(&secondary_0));
            assert!(directory.eligible(&secondary_1));
        });
    }

    #[test]
    fn test_track_primary_secondary_overlap_deduplicates() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration: Duration::from_secs(100),
        };
        let pk_a = PrivateKey::from_seed(1).public_key();
        let pk_b = PrivateKey::from_seed(2).public_key();
        let pk_c = PrivateKey::from_seed(3).public_key();

        runtime.start(|context| async move {
            // pk_b in both roles; pk_c secondary-only. pk_b is deduplicated as primary only.
            let releaser = new_releaser(context.child("releaser"));
            let mut directory =
                Directory::<_, _, ()>::init(context, vec![], my_info, config, releaser);

            assert!(
                directory
                    .track(
                        0,
                        TrackedPeers::new(
                            OrderedSet::try_from([pk_a.clone(), pk_b.clone()]).unwrap(),
                            OrderedSet::try_from([pk_b.clone(), pk_c.clone()]).unwrap(),
                        )
                        .unit(),
                    )
                    .is_some()
            );

            let peer_set = directory.get_peer_set(0).unwrap();
            assert_eq!(peer_set.secondary.len(), 1);
            assert!(peer_set.secondary.position(&pk_c).is_some());
            assert!(peer_set.secondary.position(&pk_b).is_none());

            assert_eq!(directory.peers.get(&pk_b).unwrap().primary_sets(), 1);
            assert_eq!(directory.peers.get(&pk_b).unwrap().secondary_sets(), 0);
            assert_eq!(directory.peers.get(&pk_c).unwrap().secondary_sets(), 1);

            let latest = directory.latest_update().unwrap();
            assert!(latest.latest.secondary.position(&pk_b).is_none());
            assert!(latest.latest.primary.position(&pk_b).is_some());

            let agg = directory.all();
            assert!(agg.primary.position(&pk_b).is_some());
            assert!(agg.secondary.position(&pk_b).is_none());
        });
    }

    #[test]
    fn test_demotion_from_primary_to_secondary() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(2),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration: Duration::from_secs(100),
        };
        let pk_x = PrivateKey::from_seed(1).public_key();
        let pk_y = PrivateKey::from_seed(2).public_key();

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory =
                Directory::<_, _, ()>::init(context, vec![], my_info, config, releaser);

            // Index 0: X is primary, Y is secondary.
            assert!(
                directory
                    .track(
                        0,
                        TrackedPeers::new(
                            OrderedSet::try_from([pk_x.clone()]).unwrap(),
                            OrderedSet::try_from([pk_y.clone()]).unwrap(),
                        )
                        .unit(),
                    )
                    .is_some()
            );
            assert_eq!(directory.peers.get(&pk_x).unwrap().primary_sets(), 1);
            assert_eq!(directory.peers.get(&pk_x).unwrap().secondary_sets(), 0);
            assert_eq!(directory.peers.get(&pk_y).unwrap().primary_sets(), 0);
            assert_eq!(directory.peers.get(&pk_y).unwrap().secondary_sets(), 1);

            // Index 1: X is demoted to secondary, Y is promoted to primary.
            assert!(
                directory
                    .track(
                        1,
                        TrackedPeers::new(
                            OrderedSet::try_from([pk_y.clone()]).unwrap(),
                            OrderedSet::try_from([pk_x.clone()]).unwrap(),
                        )
                        .unit(),
                    )
                    .is_some()
            );

            // Both indices retained (max_sets=2).
            assert_eq!(directory.peers.get(&pk_x).unwrap().primary_sets(), 1);
            assert_eq!(directory.peers.get(&pk_x).unwrap().secondary_sets(), 1);
            assert_eq!(directory.peers.get(&pk_y).unwrap().primary_sets(), 1);
            assert_eq!(directory.peers.get(&pk_y).unwrap().secondary_sets(), 1);

            // Aggregate: both are primary (primary-wins across sets).
            let agg = directory.all();
            assert!(agg.primary.position(&pk_x).is_some());
            assert!(agg.primary.position(&pk_y).is_some());
            assert!(agg.secondary.is_empty());

            // Index 2: only Y is primary, X is secondary. This evicts index 0.
            assert!(
                directory
                    .track(
                        2,
                        TrackedPeers::new(
                            OrderedSet::try_from([pk_y.clone()]).unwrap(),
                            OrderedSet::try_from([pk_x.clone()]).unwrap(),
                        )
                        .unit(),
                    )
                    .is_some()
            );

            // Index 0 evicted. X lost its primary from index 0.
            assert_eq!(directory.peers.get(&pk_x).unwrap().primary_sets(), 0);
            assert_eq!(directory.peers.get(&pk_x).unwrap().secondary_sets(), 2);
            assert_eq!(directory.peers.get(&pk_y).unwrap().primary_sets(), 2);
            assert_eq!(directory.peers.get(&pk_y).unwrap().secondary_sets(), 0);

            // Aggregate: X is now purely secondary, Y is purely primary.
            let agg = directory.all();
            assert!(agg.primary.position(&pk_y).is_some());
            assert!(agg.secondary.position(&pk_x).is_some());
            assert!(agg.primary.position(&pk_x).is_none());
            assert!(agg.secondary.position(&pk_y).is_none());
        });
    }

    #[test]
    fn test_all_cross_index_primary_wins_for_overlap_peer() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration: Duration::from_secs(100),
        };
        let pk_a = PrivateKey::from_seed(31).public_key();
        let pk_b = PrivateKey::from_seed(32).public_key();
        let pk_overlap = PrivateKey::from_seed(33).public_key();
        let pk_sec = PrivateKey::from_seed(34).public_key();

        runtime.start(|context| async move {
            // pk_overlap is a primary member in set 0 and listed again as secondary in set 1.
            let releaser = new_releaser(context.child("releaser"));
            let mut directory =
                Directory::<_, _, ()>::init(context, vec![], my_info, config, releaser);

            assert!(
                directory
                    .track(
                        0,
                        OrderedSet::try_from([pk_a.clone(), pk_overlap.clone()])
                            .unwrap()
                            .unit(),
                    )
                    .is_some()
            );
            assert!(
                directory
                    .track(
                        1,
                        TrackedPeers::new(
                            OrderedSet::try_from([pk_b.clone()]).unwrap(),
                            OrderedSet::try_from([pk_overlap.clone(), pk_sec.clone()]).unwrap(),
                        )
                        .unit(),
                    )
                    .is_some()
            );

            let agg = directory.all();
            assert!(
                agg.primary.position(&pk_overlap).is_some(),
                "any primary membership across tracked sets -> aggregate primary only"
            );
            assert!(
                agg.secondary.position(&pk_overlap).is_none(),
                "aggregate secondary must not duplicate keys that have a primary role somewhere"
            );
            assert!(
                agg.secondary.position(&pk_sec).is_some(),
                "peers who are only secondary across sets stay under aggregate secondary"
            );
        });
    }

    #[test]
    fn test_block_nonexistent_peer_then_add_to_set() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let unknown_pk = PrivateKey::from_seed(99).public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // Block a peer that doesn't exist yet
            directory.block(&unknown_pk);

            // Metrics should have an entry for the blocked peer
            assert!(
                directory.metrics.blocked.get_by(&unknown_pk).is_some(),
                "Blocking nonexistent peer should create metric entry"
            );

            // Peer should be blocked
            assert_eq!(directory.blocked(), 1, "One peer should be blocked");

            // Peer should not be in peers yet
            assert!(
                !directory.peers.contains_key(&unknown_pk),
                "Peer should not be in peers yet"
            );

            // Now track the peer in a set
            let peer_set: OrderedSet<_> = [unknown_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();

            // Peer should now be in peers and blocked (via PrioritySet)
            assert!(
                directory.peers.contains_key(&unknown_pk),
                "Peer should be in peers after tracking"
            );
            assert!(
                directory.blocked.contains(&unknown_pk),
                "Peer should be blocked after tracking"
            );

            // Peer should not be eligible
            assert!(
                !directory.eligible(&unknown_pk),
                "Blocked peer should not be eligible"
            );

            // Advance time past block duration
            context.sleep(block_duration + Duration::from_secs(1)).await;

            // Unblock the peer
            directory.unblock_expired();

            // Metrics entry should be removed for the unblocked peer
            assert!(
                directory.metrics.blocked.get_by(&unknown_pk).is_none(),
                "Blocked metric should be removed after unblock"
            );

            // Peer should now be eligible
            assert!(
                directory.eligible(&unknown_pk),
                "Peer should be eligible after unblock"
            );
        });
    }

    #[test]
    fn test_connected_metric_tracks_active_peers() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = PrivateKey::from_seed(1).public_key();

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );
            let peer_set: OrderedSet<_> = [pk_1.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();

            let _reservation = directory
                .accept(&pk_1, inbound(()))
                .expect("peer must reserve");
            let connected_at: i64 = context.current().epoch_millis().try_into().unwrap();
            directory.connect(&pk_1, false);

            context.sleep(Duration::from_secs(5)).await;

            let metrics = context.encode();
            assert_eq!(
                metric_value(&metrics, "directory_connected", &pk_1.to_string()),
                Some(connected_at)
            );

            directory.release(Metadata::Listener(pk_1.clone()), _reservation.id());

            let metrics = context.encode();
            assert_eq!(
                metric_value(&metrics, "directory_connected", &pk_1.to_string()),
                None
            );
        });
    }

    #[test]
    fn test_block_peer_multiple_times() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let unknown_pk = PrivateKey::from_seed(99).public_key();
        let registered_pk = PrivateKey::from_seed(50).public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // Register a peer
            let peer_set: OrderedSet<_> =
                [registered_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();
            assert!(
                directory.metrics.blocked.get_by(&registered_pk).is_none(),
                "Peer should not be blocked initially"
            );

            // Block tracked peer multiple times
            directory.block(&registered_pk);
            assert!(
                directory.metrics.blocked.get_by(&registered_pk).is_some(),
                "Tracked peer should be marked blocked"
            );

            directory.block(&registered_pk);
            assert!(
                directory.metrics.blocked.get_by(&registered_pk).is_some(),
                "Blocking same tracked peer twice should not change metric"
            );

            directory.block(&registered_pk);
            assert!(
                directory.metrics.blocked.get_by(&registered_pk).is_some(),
                "Blocking same tracked peer thrice should not change metric"
            );

            // Block a nonexistent peer multiple times
            directory.block(&unknown_pk);
            assert!(
                directory.metrics.blocked.get_by(&unknown_pk).is_some(),
                "Unknown peer should be marked blocked"
            );

            directory.block(&unknown_pk);
            assert!(
                directory.metrics.blocked.get_by(&unknown_pk).is_some(),
                "Blocking same nonexistent peer twice should not change metric"
            );

            directory.block(&unknown_pk);
            assert!(
                directory.metrics.blocked.get_by(&unknown_pk).is_some(),
                "Blocking same nonexistent peer thrice should not change metric"
            );
        });
    }

    #[test]
    fn test_blocked_peer_remains_blocked_on_update() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer_pk = peer_signer.public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();

            // Block the peer
            directory.block(&peer_pk);
            assert!(
                directory.blocked.contains(&peer_pk),
                "Peer should be blocked after call to block"
            );

            // Update with peer info while blocked
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![peer_info.clone()]);

            // Peer should still be blocked
            assert!(
                directory.blocked.contains(&peer_pk),
                "Peer should remain blocked after update"
            );

            // But info should be updated
            let record = directory.peers.get(&peer_pk).unwrap();
            assert!(
                record.ingress().is_some(),
                "Peer info should be updated while blocked"
            );

            // Advance time past block duration and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Verify the peer is unblocked with the updated info
            assert!(
                !directory.blocked.contains(&peer_pk),
                "Peer should be unblocked after expiry"
            );
            let record = directory.peers.get(&peer_pk).unwrap();
            assert!(
                record.ingress().is_some(),
                "Unblocked peer should have the updated info"
            );
        });
    }

    #[test]
    fn test_unblock_expired() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_pk = PrivateKey::from_seed(1).public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();

            // Block the peer
            directory.block(&peer_pk);
            assert!(directory.blocked.contains(&peer_pk));

            // Verify peer is blocked
            assert_eq!(directory.blocked(), 1, "Should have one blocked peer");

            // Get first expiry time
            let first_expiry = directory
                .blocked
                .get(&peer_pk)
                .expect("peer should be blocked");

            // unblock_expired should do nothing before expiry
            directory.unblock_expired();
            assert!(
                directory.blocked.contains(&peer_pk),
                "Peer should still be blocked before expiry"
            );

            // Advance time past block duration
            context.sleep(block_duration + Duration::from_secs(1)).await;

            // Now unblock_expired should unblock the peer
            directory.unblock_expired();
            assert!(
                !directory.blocked.contains(&peer_pk),
                "Peer should be unblocked after expiry"
            );

            // Verify no more blocked peers
            assert_eq!(directory.blocked(), 0, "No more blocked peers");

            // Re-block the peer and verify expiry time increased
            directory.block(&peer_pk);
            assert_eq!(directory.blocked(), 1, "Should have one blocked peer again");

            let second_expiry = directory
                .blocked
                .get(&peer_pk)
                .expect("peer should be blocked again");

            assert!(
                second_expiry > first_expiry,
                "Re-blocking should have a later expiry time"
            );
        });
    }

    #[test]
    fn test_unblock_expired_peer_removed_and_readded() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let pk_1 = PrivateKey::from_seed(1).public_key();
        let pk_2 = PrivateKey::from_seed(2).public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(1), // Only keep 1 set so we can evict peers
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // Initially no blocked peers
            assert!(
                directory.metrics.blocked.get_by(&pk_1).is_none(),
                "pk_1 should not be blocked initially"
            );

            // Add pk_1 and block it
            let peer_set: OrderedSet<_> = [pk_1.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();
            directory.block(&pk_1);
            assert!(directory.blocked.contains(&pk_1));
            assert!(
                directory.metrics.blocked.get_by(&pk_1).is_some(),
                "pk_1 should be marked blocked"
            );

            // Add a new set that evicts pk_1 (max_sets=1)
            // The blocked metric should remain since the block persists
            let peer_set_2: OrderedSet<_> = [pk_2.clone()].into_iter().try_collect().unwrap();
            directory.track(1, peer_set_2.unit()).unwrap();
            assert!(
                !directory.peers.contains_key(&pk_1),
                "pk_1 should be removed"
            );
            assert!(
                directory.metrics.blocked.get_by(&pk_1).is_some(),
                "blocked metric should persist after peer removal"
            );

            // Re-add pk_1 - should still be blocked because block persists
            let peer_set_3: OrderedSet<_> = [pk_1.clone()].into_iter().try_collect().unwrap();
            directory.track(2, peer_set_3.unit()).unwrap();
            assert!(
                directory.blocked.contains(&pk_1),
                "Re-added pk_1 should still be blocked"
            );
            assert!(
                directory.metrics.blocked.get_by(&pk_1).is_some(),
                "blocked metric should persist after re-add"
            );

            // Advance time past block duration
            context.sleep(block_duration + Duration::from_secs(1)).await;

            // Now unblock_expired should unblock pk_1
            directory.unblock_expired();
            assert!(
                !directory.blocked.contains(&pk_1),
                "pk_1 should no longer be blocked"
            );
            assert!(
                directory.metrics.blocked.get_by(&pk_1).is_none(),
                "blocked metric should be removed after unblock"
            );
        });
    }

    #[test]
    fn test_blocked_metric_multiple_peers() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let pk_1 = PrivateKey::from_seed(1).public_key();
        let pk_2 = PrivateKey::from_seed(2).public_key();
        let pk_3 = PrivateKey::from_seed(3).public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // Add all peers
            let peer_set: OrderedSet<_> = [pk_1.clone(), pk_2.clone(), pk_3.clone()]
                .into_iter()
                .try_collect()
                .unwrap();
            directory.track(0, peer_set.unit()).unwrap();
            assert_eq!(directory.blocked(), 0);

            // Block all three peers
            directory.block(&pk_1);
            assert!(directory.metrics.blocked.get_by(&pk_1).is_some());
            directory.block(&pk_2);
            assert!(directory.metrics.blocked.get_by(&pk_2).is_some());
            directory.block(&pk_3);
            assert!(directory.metrics.blocked.get_by(&pk_3).is_some());
            assert_eq!(directory.blocked(), 3);

            // Blocking again should not change anything
            directory.block(&pk_1);
            assert!(directory.metrics.blocked.get_by(&pk_1).is_some());

            // Advance time and unblock all
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();
            assert!(directory.metrics.blocked.get_by(&pk_1).is_none());
            assert!(directory.metrics.blocked.get_by(&pk_2).is_none());
            assert!(directory.metrics.blocked.get_by(&pk_3).is_none());
            assert_eq!(directory.blocked(), 0);
        });
    }

    #[test]
    fn test_blocked_peer_not_dialable() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer_pk = peer_signer.public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();

            // Update with peer info so it has a dialable address
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![peer_info]);

            // Peer should be dialable before blocking
            assert!(
                directory.dialable().peers.contains(&peer_pk),
                "Peer should be dialable before blocking"
            );

            // Block the peer
            directory.block(&peer_pk);

            // Peer should NOT be dialable while blocked
            assert!(
                !directory.dialable().peers.contains(&peer_pk),
                "Blocked peer should not be dialable"
            );

            // Advance time and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Peer should be dialable again after unblock
            assert!(
                directory.dialable().peers.contains(&peer_pk),
                "Peer should be dialable after unblock"
            );
        });
    }

    #[test]
    fn test_blocked_peer_not_acceptable() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer_pk = peer_signer.public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();

            // Update with peer info
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![peer_info]);

            // Peer should be acceptable before blocking
            assert!(
                !directory.acceptable(&peer_pk).peer().is_empty(),
                "Peer should be acceptable before blocking"
            );

            // Block the peer
            directory.block(&peer_pk);

            // Peer should NOT be acceptable while blocked
            assert!(
                directory.acceptable(&peer_pk).peer().is_empty(),
                "Blocked peer should not be acceptable"
            );

            // Advance time and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Peer should be acceptable again after unblock
            assert!(
                !directory.acceptable(&peer_pk).peer().is_empty(),
                "Peer should be acceptable after unblock"
            );
        });
    }

    #[test]
    fn test_blocked_peer_not_eligible() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_pk = PrivateKey::from_seed(1).public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();

            // Peer should be eligible before blocking
            assert!(
                directory.eligible(&peer_pk),
                "Peer should be eligible before blocking"
            );

            // Block the peer
            directory.block(&peer_pk);

            // Peer should NOT be eligible while blocked
            assert!(
                !directory.eligible(&peer_pk),
                "Blocked peer should not be eligible"
            );

            // Advance time and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Peer should be eligible again after unblock
            assert!(
                directory.eligible(&peer_pk),
                "Peer should be eligible after unblock"
            );
        });
    }

    #[test]
    fn test_blocked_peer_info_not_sharable() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer_pk = peer_signer.public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();

            // Update with peer info
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![peer_info]);

            // Reserve and connect to make peer Active (so info would be sharable)
            let reservation = directory.dial(&peer_pk);
            assert!(reservation.is_some(), "Should be able to dial peer");
            directory.connect(&peer_pk, true);

            // Verify info is sharable when connected
            assert!(
                directory.info(&peer_pk).is_some(),
                "Connected peer's info should be sharable"
            );

            // Block the peer - this should trigger disconnect (making status Inert)
            directory.block(&peer_pk);

            // Release the reservation to simulate the connection being killed
            directory.release(
                Metadata::Dialer(peer_pk.clone(), Ingress::Socket(test_socket())),
                reservation.as_ref().unwrap().0.id(),
            );

            // Now info should NOT be sharable (peer is Inert after block/disconnect)
            assert!(
                directory.info(&peer_pk).is_none(),
                "Blocked peer's info should not be sharable after disconnect"
            );

            // Advance time and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Info still not sharable because peer is not connected
            assert!(
                directory.info(&peer_pk).is_none(),
                "Unblocked but disconnected peer's info should not be sharable"
            );
        });
    }

    #[test]
    fn test_bootstrapper_remains_persistent_after_blocking() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let bootstrapper_pk = PrivateKey::from_seed(1).public_key();
        let bootstrapper_ingress = Ingress::Socket(SocketAddr::from(([1, 2, 3, 4], 8080)));
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            // Initialize with a bootstrapper
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![(bootstrapper_pk.clone(), bootstrapper_ingress, ())],
                my_info,
                config,
                releaser,
            );

            // Verify bootstrapper is not deletable (because it's persistent)
            let record = directory.peers.get(&bootstrapper_pk).unwrap();
            assert!(
                !record.deletable(),
                "Bootstrapper should not be deletable (persistent)"
            );

            // Block the bootstrapper
            directory.block(&bootstrapper_pk);
            assert!(
                directory.blocked.contains(&bootstrapper_pk),
                "Bootstrapper should be blocked"
            );

            // Verify bootstrapper is STILL not deletable after blocking
            // (blocking should NOT change persistence)
            let record = directory.peers.get(&bootstrapper_pk).unwrap();
            assert!(
                !record.deletable(),
                "Bootstrapper should still not be deletable after blocking"
            );

            // Advance time and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Verify bootstrapper is still not deletable after unblock
            let record = directory.peers.get(&bootstrapper_pk).unwrap();
            assert!(
                !record.deletable(),
                "Bootstrapper should remain not deletable after unblock"
            );
        });
    }

    #[test]
    fn test_infos_excludes_blocked_peers() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer_1 = PrivateKey::from_seed(1);
        let peer_pk_1 = peer_signer_1.public_key();
        let peer_signer_2 = PrivateKey::from_seed(2);
        let peer_pk_2 = peer_signer_2.public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // Add both peers to a set
            let peer_set: OrderedSet<_> = [peer_pk_1.clone(), peer_pk_2.clone()]
                .into_iter()
                .try_collect()
                .unwrap();
            directory.track(0, peer_set.unit()).unwrap();

            // Update with peer info for both (use timestamp 0 to pass the epoch_millis filter)
            let peer_info_1 = create_info(&peer_signer_1, test_socket(), 0);
            let peer_info_2 =
                create_info(&peer_signer_2, SocketAddr::from(([9, 9, 9, 9], 9090)), 0);
            directory.update_peers(vec![peer_info_1, peer_info_2]);

            // Connect both peers to make them Active (sharable)
            let reservation_1 = directory.dial(&peer_pk_1);
            assert!(reservation_1.is_some());
            directory.connect(&peer_pk_1, true);

            let reservation_2 = directory.dial(&peer_pk_2);
            assert!(reservation_2.is_some());
            directory.connect(&peer_pk_2, true);

            // Create a bit vector requesting info for both peers (bits = false means "want info")
            let bit_vec = types::BitVec {
                index: 0,
                bits: BitMap::zeroes(2),
            };

            // Both peers' info should be returned
            let infos = directory.infos(&bit_vec).unwrap();
            assert_eq!(infos.len(), 2, "Should have info for both peers");

            // Block peer 1 and release their connection
            directory.block(&peer_pk_1);
            directory.release(
                Metadata::Dialer(peer_pk_1.clone(), Ingress::Socket(test_socket())),
                reservation_1.as_ref().unwrap().0.id(),
            );

            // Now only peer 2's info should be returned (peer 1 is Inert after disconnect)
            let infos = directory.infos(&bit_vec).unwrap();
            assert_eq!(
                infos.len(),
                1,
                "Should only have info for unblocked connected peer"
            );
            assert_eq!(
                infos[0].public_key, peer_pk_2,
                "Returned info should be for peer 2"
            );
        });
    }

    #[test]
    fn test_reservation_rate_limits_redial() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer_pk = peer_signer.public_key();
        let cooldown = Duration::from_secs(1);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: cooldown,
            block_duration: Duration::from_secs(100),
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![peer_info]);

            let reservation = directory.dial(&peer_pk).expect("first dial should succeed");
            let id = reservation.0.id();
            drop(reservation);
            directory.release(
                Metadata::Dialer(peer_pk.clone(), Ingress::Socket(test_socket())),
                id,
            );

            assert!(
                directory.dial(&peer_pk).is_none(),
                "should be rate-limited immediately after release"
            );
            assert!(
                !directory.dialable().peers.contains(&peer_pk),
                "should not appear in dialable list during rate-limit window"
            );

            // After the jitter window (up to 2x interval), peer becomes dialable again.
            context.sleep(cooldown * 2).await;
            assert!(directory.dialable().peers.contains(&peer_pk));
            directory
                .dial(&peer_pk)
                .expect("should succeed after interval");
        });
    }

    /// Checks that the peer has one failed dial after its dialed session is released next to a
    /// connected, dialed replacement and the replacement is released after it.
    #[test]
    fn test_replaced_connection_is_not_a_dial_failure() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer = peer_signer.public_key();
        let cooldown = Duration::from_millis(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(2),
            dial_fail_limit: 2,
            peer_connection_cooldown: cooldown,
            block_duration: Duration::from_secs(100),
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, u8>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
                |_, _| true,
            );
            let suited = |suite: u8| Map::try_from([(peer.clone(), suite)]).unwrap().into();

            // Dial the peer under suite 1 and connect.
            directory.track(0, suited(1)).unwrap();
            directory.update_peers(vec![create_info(&peer_signer, test_socket(), 200)]);
            let (old, _) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 0, true), ConnectResult::Session);

            // Dial a replacement under suite 2 and connect it. The old connection then closes.
            directory.track(1, suited(2)).unwrap();
            context.sleep(cooldown * 2).await;
            let (new, _) = directory
                .dial(&peer)
                .expect("peer must reserve a replacement");
            assert_eq!(
                directory.connect(&peer, 0, true),
                ConnectResult::Replacement
            );
            assert!(directory.release(old.metadata().clone(), old.id()));

            // Losing the replacement is the peer's first failed dial.
            assert!(directory.release(new.metadata().clone(), new.id()));
            let record = directory.peers.get(&peer).unwrap();
            assert!(record.want(1));
            assert!(!record.want(2));
        });
    }

    /// Checks that the replacement failures of a peer count only the replacements we dialed that
    /// were released while the peer kept its connection.
    #[test]
    fn test_replacement_failures_metric_counts_released_replacement_dials() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer = peer_signer.public_key();
        let cooldown = Duration::from_millis(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(2),
            dial_fail_limit: 2,
            peer_connection_cooldown: cooldown,
            block_duration: Duration::from_secs(100),
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, u8>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
                |_, _| true,
            );
            let suited = |suite: u8| Map::try_from([(peer.clone(), suite)]).unwrap().into();
            let failures = || {
                metric_value(
                    &context.encode(),
                    "directory_replacement_failures_total",
                    &peer.to_string(),
                )
            };

            // A dial released while the peer has no connection is not a replacement.
            directory.track(0, suited(1)).unwrap();
            directory.update_peers(vec![create_info(&peer_signer, test_socket(), 200)]);
            let (first, _) = directory.dial(&peer).expect("peer must reserve");
            assert!(directory.release(first.metadata().clone(), first.id()));
            assert_eq!(failures(), None);

            // Dial the peer under suite 1 and connect.
            context.sleep(cooldown * 2).await;
            let (old, _) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 0, true), ConnectResult::Session);

            // A replacement we dialed under suite 2 is released next to the connection.
            directory.track(1, suited(2)).unwrap();
            context.sleep(cooldown * 2).await;
            let (failed, suite) = directory
                .dial(&peer)
                .expect("peer must reserve a replacement");
            assert_eq!(suite.peer, 2);
            assert!(!directory.release(failed.metadata().clone(), failed.id()));
            assert_eq!(failures(), Some(1));

            // A replacement the peer dialed is released next to the connection.
            context.sleep(cooldown * 2).await;
            let inbound = directory
                .accept(&peer, inbound(2))
                .expect("peer must reserve a replacement");
            assert!(!directory.release(inbound.metadata().clone(), inbound.id()));
            assert_eq!(failures(), Some(1));

            // A replacement we dialed becomes the connection and is released as one.
            context.sleep(cooldown * 2).await;
            let (new, _) = directory
                .dial(&peer)
                .expect("peer must reserve a replacement");
            assert_eq!(
                directory.connect(&peer, 0, true),
                ConnectResult::Replacement
            );
            assert!(directory.release(old.metadata().clone(), old.id()));
            assert!(directory.release(new.metadata().clone(), new.id()));
            assert_eq!(failures(), Some(1));
        });
    }

    #[test]
    fn test_dialable_next_query_at_reflects_rate_limit() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer_pk = peer_signer.public_key();
        let cooldown = Duration::from_secs(1);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: cooldown,
            block_duration: Duration::from_secs(100),
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![peer_info]);

            let reservation = directory.dial(&peer_pk).expect("first dial should succeed");
            let reserved_at = context.current();
            let id = reservation.0.id();
            drop(reservation);
            directory.release(
                Metadata::Dialer(peer_pk.clone(), Ingress::Socket(test_socket())),
                id,
            );

            // next_query_at reflects the jittered next_dial_at (between 1x and 2x interval).
            let dialable = directory.dialable();
            assert!(!dialable.peers.contains(&peer_pk));
            let nqa = dialable.next_query_at.unwrap();
            assert!(nqa >= reserved_at + cooldown);
            assert!(nqa <= reserved_at + cooldown * 2);
        });
    }

    #[test]
    fn test_dialable_empty() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(200),
            block_duration: Duration::from_secs(100),
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            let dialable = directory.dialable();
            assert!(dialable.peers.is_empty());
            assert_eq!(dialable.next_query_at, None);
        });
    }

    #[test]
    fn test_dialable_next_query_at_includes_blocked() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer_pk = peer_signer.public_key();
        let block_duration = Duration::from_secs(3600);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(200),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![peer_info]);

            directory.block(&peer_pk);
            let dialable = directory.dialable();
            assert!(dialable.peers.is_empty());
            assert_eq!(
                dialable.next_query_at,
                Some(context.current() + block_duration)
            );
        });
    }

    #[test]
    fn test_dialable_expired_block_without_unblock() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer_pk = peer_signer.public_key();
        let block_duration = Duration::from_secs(1);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(200),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![peer_info]);

            directory.block(&peer_pk);
            assert!(directory.dialable().peers.is_empty());

            // Advance past the block expiry but do NOT call unblock_expired().
            context.sleep(block_duration + Duration::from_secs(1)).await;

            // The peer should still be dialable despite the stale block entry.
            let dialable = directory.dialable();
            assert!(
                dialable.peers.contains(&peer_pk),
                "expired block should not prevent dialing"
            );
            assert_eq!(
                dialable.next_query_at, None,
                "expired block should not contribute a stale hint"
            );

            // Reservation should also succeed.
            directory
                .dial(&peer_pk)
                .expect("expired block should not prevent reservation");
        });
    }

    #[test]
    fn test_reblock_after_expired_block_without_unblock() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer_pk = peer_signer.public_key();
        let block_duration = Duration::from_secs(1);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(200),
            block_duration,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![peer_info]);

            directory.block(&peer_pk);
            assert!(directory.dialable().peers.is_empty());

            // Advance past expiry without calling unblock_expired().
            context.sleep(block_duration + Duration::from_secs(1)).await;

            // Re-block should succeed despite stale entry.
            directory.block(&peer_pk);
            assert!(
                directory.dialable().peers.is_empty(),
                "re-blocked peer should not be dialable"
            );
            assert!(
                directory.dial(&peer_pk).is_none(),
                "re-blocked peer should not be reservable"
            );
        });
    }

    #[test]
    fn test_dial_rejects_peer_demoted_to_secondary() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer_pk = peer_signer.public_key();
        let other_pk = PrivateKey::from_seed(2).public_key();
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(1),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration: Duration::from_secs(100),
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // The dialer snapshots dialable peers while the peer is primary.
            let primary: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, primary.unit()).unwrap();
            directory.update_peers(vec![create_info(&peer_signer, test_socket(), 0)]);
            assert_eq!(directory.dialable().peers, vec![peer_pk.clone()]);

            // The next set keeps the peer only as secondary and evicts the old set.
            directory
                .track(
                    1,
                    TrackedPeers::new(
                        OrderedSet::try_from([other_pk]).unwrap(),
                        OrderedSet::try_from([peer_pk.clone()]).unwrap(),
                    )
                    .unit(),
                )
                .unwrap();
            assert!(directory.eligible(&peer_pk));
            assert!(!directory.dialable().peers.contains(&peer_pk));

            // Outbound dialing is restricted to primary (or persistent) peers, so a dial request
            // from the stale snapshot must not reserve the secondary peer.
            assert!(
                directory.dial(&peer_pk).is_none(),
                "secondary-only peer must not be reserved for an outbound dial"
            );
        });
    }

    #[test]
    fn test_dial_rejects_ingress_disallowed_after_update() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer_pk = peer_signer.public_key();
        let config = Config {
            allow_private_ips: false,
            allow_dns: false,
            max_sets: NZUsize!(1),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration: Duration::from_secs(100),
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );

            // The dialer snapshots the peer while it advertises a dialable socket.
            let primary: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, primary.unit()).unwrap();
            directory.update_peers(vec![create_info(&peer_signer, test_socket(), 0)]);
            assert_eq!(directory.dialable().peers, vec![peer_pk.clone()]);

            // The peer then advertises a DNS ingress, which this node does not allow.
            let dns = types::Info::sign(
                peer_pk.clone(),
                NAMESPACE,
                Ingress::Dns {
                    host: hostname!("peer.example.com"),
                    port: 8080,
                },
                1,
                |namespace, message| peer_signer.sign(namespace, message),
            );
            directory.update_peers(vec![dns]);
            assert!(directory.dialable().peers.is_empty());

            // A dial request from the stale snapshot must not hand out the disallowed ingress.
            assert!(directory.dial(&peer_pk).is_none());
        });
    }

    #[test]
    fn test_block_with_unbounded_duration_does_not_panic() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = create_info(&signer, test_socket(), 100);
        let peer_pk = PrivateKey::from_seed(1).public_key();
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(1),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration: Duration::MAX,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                vec![],
                my_info,
                config,
                releaser,
            );
            let primary: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, primary.unit()).unwrap();

            // A block that never expires must not overflow the expiry computation.
            assert!(directory.block(&peer_pk));
            assert!(!directory.eligible(&peer_pk));
        });
    }
}
