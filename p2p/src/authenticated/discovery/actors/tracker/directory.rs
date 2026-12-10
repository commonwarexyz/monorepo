use super::{Metadata, Reservation, bit_set::BitSet, metrics::Metrics, record::Record};
use crate::{
    Ingress, PeerSetUpdate, TrackedPeers,
    authenticated::{
        Suite,
        dialing::{
            ConnectResult, DialStatus, Dialable, ReserveResult, Slot, Status, Teardown, earliest,
        },
        discovery::{
            actors::tracker::ingress::Releaser,
            types::{self, KnownSuites, Myself, Signed},
        },
    },
    utils::PeerSetsAtIndex as PeerSetsAtIndexBase,
};
use commonware_runtime::{Clock, Metrics as RuntimeMetrics, Spawner, telemetry::metrics::GaugeExt};
use commonware_utils::{
    Array, PrioritySet, SystemTimeExt,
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
type PeerSetsAtIndex<N, S> = PeerSetsAtIndexBase<BitSet<N, S>, OrderedSet<N>>;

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
pub struct Directory<E: Rng + Clock + RuntimeMetrics, N: Array, S> {
    context: E,

    /// The local node's address, signed for a suite on demand.
    myself: Myself<N, S>,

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
    peers: HashMap<N, Record<N, S>>,

    /// Primary and secondary peer sets indexed by peer set ID.
    ///
    /// Primary entries carry each peer's suite alongside its knowledge bit. Secondaries do not
    /// participate in BitVec knowledge gossip and are stored as plain ordered sets.
    peer_sets: BTreeMap<u64, PeerSetsAtIndex<N, S>>,

    /// Named suites held across tracked peer sets, shared with peer actors for stateless record
    /// verification.
    known: KnownSuites<N, S>,

    /// Tracks blocked peers and their unblock time. This is the source of truth for
    /// whether a peer is blocked, persisting even if the peer record is deleted.
    blocked: PrioritySet<N, SystemTime>,

    /// The releaser for the tracker actor.
    releaser: Releaser<N>,

    /// Number of reservations granted. Used as the next reservation ID.
    reservations: u64,

    /// The metrics for the records.
    metrics: Metrics<N>,
}

impl<E: Spawner + Rng + Clock + RuntimeMetrics, N: Array, S: Suite> Directory<E, N, S> {
    /// Create a new set of records using the given bootstrappers and local node information.
    ///
    /// Each bootstrapper comes with its configured address and fallback suite. Tracked peer sets
    /// override that suite while active, and evicting the last set naming the bootstrapper
    /// restores it.
    pub fn init(
        context: E,
        bootstrappers: Vec<(N, Ingress, S)>,
        myself: Myself<N, S>,
        known: KnownSuites<N, S>,
        cfg: Config,
        releaser: Releaser<N>,
    ) -> Self {
        // Create the list of peers and add the bootstrappers.
        let mut peers = HashMap::new();
        for (peer, ingress, suite) in bootstrappers {
            peers.insert(peer, Record::bootstrapper(ingress, suite));
        }

        // Add myself to the list of peers.
        // Overwrites the entry if myself is also a bootstrapper.
        peers.insert(myself.public_key.clone(), Record::myself());

        // Other initialization.
        let metrics = Metrics::init(&context);
        let _ = metrics.tracked.try_set(peers.len() - 1); // Exclude self

        let directory = Self {
            context,
            myself,
            allow_private_ips: cfg.allow_private_ips,
            allow_dns: cfg.allow_dns,
            max_sets: cfg.max_sets,
            dial_fail_limit: cfg.dial_fail_limit,
            block_duration: cfg.block_duration,
            peer_connection_cooldown: cfg.peer_connection_cooldown,
            peers,
            peer_sets: BTreeMap::new(),
            known,
            blocked: PrioritySet::new(),
            releaser,
            reservations: 0,
            metrics,
        };
        for peer in directory.peers.keys() {
            directory.sync_known(peer);
        }
        directory
    }

    /// Releases reservation `id` of a peer.
    ///
    /// Returns `true` if this released the peer's connection, and `false` if it released a
    /// replacement. A replacement left behind becomes the peer's connection.
    pub fn release(&mut self, metadata: Metadata<N>, id: u64) -> bool {
        let peer = metadata.public_key();
        let Some(record) = self.peers.get_mut(peer) else {
            return false;
        };
        self.metrics.reserved.dec();
        if !record.release(id) {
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
        self.update_knowledge(peer);
        self.delete_if_needed(peer);
        true
    }

    /// Returns which of the peer's connections reservation `id` holds, or `None` if the peer
    /// does not hold it.
    pub fn slot(&self, peer: &N, id: u64) -> Option<Slot> {
        self.peers.get(peer)?.slot(id)
    }

    /// Returns whether the peer's session and replacement must be closed because the peer is
    /// blocked or not tracked, or because the connection is stale.
    pub fn teardown(&self, peer: &N) -> Teardown {
        if self.is_blocked(peer) {
            return Teardown::ALL;
        }
        self.peers.get(peer).map_or(Teardown::ALL, Record::teardown)
    }

    /// Marks the reserved connection of a peer as connected.
    ///
    /// Returns [ConnectResult::Replacement] if the peer was already connected. The new
    /// connection then replaces the old one once the old one is released. Returns
    /// [ConnectResult::Rejected] if the reservation was invalidated.
    ///
    /// # Panics
    ///
    /// Panics if the peer has no record or if the peer has no reserved connection.
    pub fn connect(&mut self, peer: &N, dialer: bool) -> ConnectResult {
        let record = self.peers.get_mut(peer).unwrap();
        let result = record.connect();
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
        self.update_knowledge(peer);
        result
    }

    /// Using a list of peer information, each with the suite it was verified under, update the
    /// records.
    ///
    /// A record whose suite the peer is no longer accepted under is dropped.
    pub fn update_peers(&mut self, infos: Vec<(Signed<N>, S)>) {
        for (info, suite) in infos {
            // Update peer address
            //
            // It is not safe to rate limit how many times this can happen
            // over some interval because a malicious peer may just replay
            // old IPs to prevent us from propagating a new one.
            let peer = info.public_key().clone();
            let Some(record) = self.peers.get_mut(&peer) else {
                continue;
            };
            if !record.update(suite, info) {
                continue;
            }
            self.metrics.updates.get_or_create_by(&peer).inc();

            // We may have to update the primary sets.
            self.update_knowledge(&peer);
            debug!(?peer, "updated peer record");
        }
    }

    /// Using a list of peer information, each verified under the key its name is, update the
    /// records.
    ///
    /// A record is kept under every legacy keyed suite its peer is accepted under
    /// ([crate::authenticated::discovery::Records::scheme] returns `None`). A record of a peer
    /// with no such suite is dropped.
    pub fn update_keyed(&mut self, infos: Vec<types::Info<N>>) {
        for info in infos {
            let peer = info.public_key.clone();
            let Some(record) = self.peers.get_mut(&peer) else {
                continue;
            };

            // The suites give the peer one key, so the one signature is a record under each.
            let keys = &self.myself.keys;
            let mut updated = false;
            for suite in record.suites() {
                if keys.scheme(&suite).is_some() {
                    continue;
                }
                updated |= record.update(suite, Signed::Keyed(info.clone()));
            }
            if !updated {
                continue;
            }
            self.metrics.updates.get_or_create_by(&peer).inc();

            // We may have to update the primary sets.
            self.update_knowledge(&peer);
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
        peers: TrackedPeers<OrderedMap<N, S>>,
    ) -> Option<OrderedSet<N>> {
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
        let secondary_deduped: OrderedSet<N> = OrderedSet::from_iter_dedup(
            peers
                .secondary
                .iter()
                .filter(|s| peers.primary.position(s).is_none())
                .cloned(),
        );

        // Track each primary in `self.peers`.
        let mut kill_peers = Vec::new();
        let mut affected = Vec::new();
        let keys = &self.myself.keys;
        for (primary, suite) in peers.primary.iter_pairs() {
            let record = self.peers.entry(primary.clone()).or_insert_with(|| {
                self.metrics.tracked.inc();
                Record::unknown()
            });
            let keyed = keys
                .scheme(suite)
                .is_none()
                .then(|| record.keyed_record().cloned())
                .flatten();
            record.register(index, suite.clone());
            if let Some(keyed) = keyed {
                record.update(suite.clone(), keyed);
            }
            if record.needs_teardown() {
                kill_peers.push(primary.clone());
            }
            record.increment_primary();
            affected.push(primary.clone());
        }

        // Create and store new secondary peer set.
        for secondary in secondary_deduped.iter() {
            let suite = peers.secondary.get_value(secondary).unwrap().clone();
            let record = self.peers.entry(secondary.clone()).or_insert_with(|| {
                self.metrics.tracked.inc();
                Record::unknown()
            });
            let keyed = keys
                .scheme(&suite)
                .is_none()
                .then(|| record.keyed_record().cloned())
                .flatten();
            record.register(index, suite.clone());
            if let Some(keyed) = keyed {
                record.update(suite, keyed);
            }
            if record.needs_teardown() {
                kill_peers.push(secondary.clone());
            }
            record.increment_secondary();
            affected.push(secondary.clone());
        }
        self.peer_sets.insert(
            index,
            PeerSetsAtIndex {
                primary: BitSet::new(peers.primary),
                secondary: secondary_deduped,
            },
        );

        // Remove oldest tracked peer sets if necessary.
        while self.peer_sets.len() > self.max_sets.get() {
            let (index, sets) = self.peer_sets.pop_first().unwrap();
            debug!(index, "removed oldest tracked peer sets");
            for primary in &sets.primary {
                let record = self.peers.get_mut(primary).unwrap();
                record.decrement_primary();
                record.unregister(index);
                self.queue_if_needs_teardown(primary, &mut kill_peers);
                affected.push(primary.clone());
            }
            for secondary in sets.secondary.iter() {
                let record = self.peers.get_mut(secondary).unwrap();
                record.decrement_secondary();
                record.unregister(index);
                self.queue_if_needs_teardown(secondary, &mut kill_peers);
                affected.push(secondary.clone());
            }
        }

        // Refresh knowledge bits and shared named suites once per affected peer.
        for peer in OrderedSet::from_iter_dedup(affected).iter() {
            self.update_knowledge(peer);
            self.sync_known(peer);
        }

        Some(OrderedSet::from_iter_dedup(kill_peers))
    }

    /// Refreshes the shared named-suite entry for `peer` from its currently tracked suites.
    ///
    /// # Panics
    ///
    /// Panics if two distinct active named suites for `peer` share the same scheme byte.
    fn sync_known(&self, peer: &N) {
        let keys = &self.myself.keys;
        let entries: Vec<(u8, S)> = self
            .peers
            .get(peer)
            .map(|record| {
                let mut entries: Vec<(u8, S)> = Vec::new();
                for suite in record.suites() {
                    let Some(scheme) = keys.scheme(&suite) else {
                        continue;
                    };
                    assert!(
                        entries.iter().all(|(existing, _)| *existing != scheme),
                        "active named suites for peer {peer:?} must use distinct scheme bytes (duplicate scheme {scheme})"
                    );
                    entries.push((scheme, suite));
                }
                entries
            })
            .unwrap_or_default();
        if *peer == self.myself.public_key {
            return;
        }
        let mut known = self.known.write();
        if entries.is_empty() {
            known.remove(peer);
        } else {
            known.insert(peer.clone(), entries);
        }
    }

    /// Sets the knowledge bit of `peer` in every tracked set that has it as a primary: whether
    /// this node holds a record of the peer verified under the suite that set registers for it or
    /// needs none ([Record::want]).
    ///
    /// Called whenever an input of [Record::want] changes: a record is stored or dropped, the
    /// connection or the count of failed dials changes, or a set is tracked or evicted.
    fn update_knowledge(&mut self, peer: &N) {
        let Some(record) = self.peers.get(peer) else {
            return;
        };
        for entry in self.peer_sets.values_mut() {
            let Some(idx) = entry.primary.position(peer) else {
                continue;
            };
            let known = !record.want(entry.primary.suite(idx), self.dial_fail_limit);
            assert!(
                entry.primary.update_at(idx, known),
                "a primary peer of a set must have a knowledge bit"
            );
        }
    }

    /// Gets the peer set (primary and secondary) at the given index.
    pub fn get_peer_set(&self, index: u64) -> Option<TrackedPeers<OrderedSet<N>>> {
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
    pub fn latest_update(&self) -> Option<PeerSetUpdate<N>> {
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
    pub fn dial(&mut self, peer: &N) -> Option<(Reservation<N>, S)> {
        let record = self.peers.get(peer)?;

        // Only an unavailable peer is refused here because the reservation enforces the cooldown.
        let now = self.context.current();
        if record.dialable(now, self.allow_private_ips, self.allow_dns) == DialStatus::Unavailable {
            return None;
        }
        let ingress = record.ingress()?.clone();
        let suite = record.suite()?.clone();
        let reservation = self.reserve(Metadata::Dialer(peer.clone(), ingress), suite.clone())?;
        Some((reservation, suite))
    }

    /// Attempt to reserve a peer for the listener after a handshake under `suite`.
    ///
    /// Returns `Some` on success, `None` otherwise.
    pub fn listen(&mut self, peer: &N, suite: S) -> Option<Reservation<N>> {
        // Reserve checks suite openness and enforces cooldown.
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
    fn is_blocked(&self, peer: &N) -> bool {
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
    pub fn block(&mut self, peer: &N) -> bool {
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
    pub fn all(&self) -> TrackedPeers<OrderedSet<N>> {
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

    /// Returns the local record signed for a connection under `suite`, the suite the connection
    /// was authenticated under, or `None` if the handshake holds no key for it.
    ///
    /// The connection ran the configuration `suite` selects, so the peer verifies the record under
    /// the key it registers for the local node with that configuration.
    pub fn greeting(&self, suite: &S) -> Option<Signed<N>> {
        self.myself.sign(suite)
    }

    /// Returns all available peer information for a given bit vector.
    ///
    /// Each record shared is one verified under the suite the bit vector's set registers for its
    /// peer. Returns `None` if the bit vector is malformed.
    pub fn infos(&mut self, bit_vec: &types::BitVec) -> Option<Vec<Signed<N>>> {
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

        // Compile peers to send. The suites are ordered like the bits.
        let now = self.context.current().epoch_millis();
        let myself = &self.myself;
        let peers_map = &mut self.peers;
        let mut peers = Vec::new();
        for ((peer, suite), known) in entry.primary.iter_pairs().zip(bit_vec.bits.iter()) {
            // Only consider peers that the requester wants
            if known {
                continue;
            }
            // Share only a record held under the suite this set registers for the peer.
            let info = if *peer == myself.public_key {
                peers_map
                    .get_mut(&myself.public_key)
                    .and_then(|record| record.attested(suite, || myself.sign(suite)))
            } else {
                peers_map.get(peer).and_then(|r| r.sharable(suite))
            };

            // We may have information signed over a timestamp greater than the current time,
            // but within our synchrony bound. Avoid sharing this information as it could get us
            // blocked by other peers due to clock skew. Consider timestamps earlier than the
            // current time to be safe enough to share.
            peers.extend(info.filter(|i| i.timestamp() <= now));
        }

        Some(peers)
    }

    /// Returns true if the peer is eligible for connection.
    ///
    /// A peer is eligible if it is in a peer set (or is persistent), not blocked, and not ourselves.
    pub fn eligible(&self, peer: &N) -> bool {
        !self.is_blocked(peer) && self.peers.get(peer).is_some_and(|r| r.eligible())
    }

    /// Returns dialable peers and the next time another peer may become dialable.
    pub fn dialable(&self) -> Dialable<N> {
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

    /// Returns the suites to accept this peer under, from its latest peer set to its oldest, or
    /// none if the peer is not acceptable (we cannot accept an incoming connection from them).
    ///
    /// A connected peer is accepted again only under a suite preferred over the one its
    /// connection runs under, to replace that connection, and not under a suite that must wait
    /// for the cooldown ([Record::cooling]).
    pub fn acceptable(&self, peer: &N) -> Vec<S> {
        if self.is_blocked(peer) {
            return Vec::new();
        }
        let now = self.context.current();
        self.peers
            .get(peer)
            .filter(|record| record.acceptable())
            .map(|record| record.admitted(now))
            .unwrap_or_default()
    }

    /// Returns the peers that are currently blocked.
    pub fn blocked_peers(&self) -> OrderedSet<N> {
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
    fn reserve(&mut self, metadata: Metadata<N>, suite: S) -> Option<Reservation<N>> {
        let peer = metadata.public_key();

        // Not reservable (must be in a peer set)
        if !self.eligible(peer) {
            return None;
        }

        // Reserve
        let record = self.peers.get_mut(peer).unwrap();
        let id = self.reservations;
        match record.reserve(&mut self.context, self.peer_connection_cooldown, id, suite) {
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
    fn queue_if_needs_teardown(&mut self, peer: &N, kill_peers: &mut Vec<N>) {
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
    fn delete_if_needed(&mut self, peer: &N) {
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
    use crate::authenticated::discovery::{Records, actors::tracker::ingress, types};
    use commonware_actor::mailbox;
    use commonware_codec::{Copying, DecodeExt as _, Encode as _, FixedSize};
    use commonware_cryptography::{
        Signer, Verifier as _,
        secp256r1::standard::{PrivateKey, PublicKey, Signature},
    };
    use commonware_runtime::{Clock, IoBuf, Runner, Supervisor as _, deterministic};
    use commonware_utils::{
        NZUsize, SystemTimeExt, TryCollect,
        bitmap::BitMap,
        hostname,
        ordered::{Map, Set as OrderedSet},
    };
    use rstest::rstest;
    use std::{net::SocketAddr, sync::Arc};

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
    ) -> Releaser<C> {
        let (tx, _rx) = mailbox::new::<ingress::Message<C, ()>>(metrics, NZUsize!(1024));
        Releaser::new(tx)
    }

    #[test]
    fn test_track_kills_connected_peer_removed_from_sets() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            let set_0: OrderedSet<_> = [peer_1.clone()].into_iter().try_collect().unwrap();
            directory.track(0, set_0.into()).unwrap();
            let reservation = directory.listen(&peer_1, ()).expect("peer must reserve");
            directory.connect(&peer_1, false);

            let set_1: OrderedSet<_> = [peer_2.clone()].into_iter().try_collect().unwrap();
            let kill_peers = directory.track(1, set_1.into()).unwrap();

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
            let mut directory = Directory::<_, _, ()>::init(
                context,
                vec![],
                my_info,
                KnownSuites::default(),
                config,
                releaser,
            );

            assert!(
                directory
                    .track(
                        0,
                        TrackedPeers::new(
                            OrderedSet::try_from([primary_0]).unwrap(),
                            OrderedSet::try_from([secondary_0.clone()]).unwrap(),
                        )
                        .into(),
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
                        .into(),
                    )
                    .is_some()
            );
            assert!(directory.eligible(&secondary_0));
            assert!(directory.eligible(&secondary_1));

            assert!(
                directory
                    .track(2, OrderedSet::try_from([primary_2]).unwrap().into(),)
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
            let mut directory = Directory::<_, _, ()>::init(
                context,
                vec![],
                my_info,
                KnownSuites::default(),
                config,
                releaser,
            );

            assert!(
                directory
                    .track(
                        0,
                        TrackedPeers::new(
                            OrderedSet::try_from([pk_a.clone(), pk_b.clone()]).unwrap(),
                            OrderedSet::try_from([pk_b.clone(), pk_c.clone()]).unwrap(),
                        )
                        .into(),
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
            let mut directory = Directory::<_, _, ()>::init(
                context,
                vec![],
                my_info,
                KnownSuites::default(),
                config,
                releaser,
            );

            // Index 0: X is primary, Y is secondary.
            assert!(
                directory
                    .track(
                        0,
                        TrackedPeers::new(
                            OrderedSet::try_from([pk_x.clone()]).unwrap(),
                            OrderedSet::try_from([pk_y.clone()]).unwrap(),
                        )
                        .into(),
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
                        .into(),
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
                        .into(),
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
            let mut directory = Directory::<_, _, ()>::init(
                context,
                vec![],
                my_info,
                KnownSuites::default(),
                config,
                releaser,
            );

            assert!(
                directory
                    .track(
                        0,
                        OrderedSet::try_from([pk_a.clone(), pk_overlap.clone()])
                            .unwrap()
                            .into(),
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
                        .into(),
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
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
            directory.track(0, peer_set.into()).unwrap();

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );
            let peer_set: OrderedSet<_> = [pk_1.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();

            let _reservation = directory.listen(&pk_1, ()).expect("peer must reserve");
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            // Register a peer
            let peer_set: OrderedSet<_> =
                [registered_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();

            // Block the peer
            directory.block(&peer_pk);
            assert!(
                directory.blocked.contains(&peer_pk),
                "Peer should be blocked after call to block"
            );

            // Update with peer info while blocked
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![(Signed::Keyed(peer_info.clone()), ())]);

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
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
            directory.track(0, peer_set.into()).unwrap();
            directory.block(&pk_1);
            assert!(directory.blocked.contains(&pk_1));
            assert!(
                directory.metrics.blocked.get_by(&pk_1).is_some(),
                "pk_1 should be marked blocked"
            );

            // Add a new set that evicts pk_1 (max_sets=1)
            // The blocked metric should remain since the block persists
            let peer_set_2: OrderedSet<_> = [pk_2.clone()].into_iter().try_collect().unwrap();
            directory.track(1, peer_set_2.into()).unwrap();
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
            directory.track(2, peer_set_3.into()).unwrap();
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            // Add all peers
            let peer_set: OrderedSet<_> = [pk_1.clone(), pk_2.clone(), pk_3.clone()]
                .into_iter()
                .try_collect()
                .unwrap();
            directory.track(0, peer_set.into()).unwrap();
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();

            // Update with peer info so it has a dialable address
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![(Signed::Keyed(peer_info), ())]);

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();

            // Update with peer info
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![(Signed::Keyed(peer_info), ())]);

            // Peer should be acceptable before blocking
            assert!(
                !directory.acceptable(&peer_pk).is_empty(),
                "Peer should be acceptable before blocking"
            );

            // Block the peer
            directory.block(&peer_pk);

            // Peer should NOT be acceptable while blocked
            assert!(
                directory.acceptable(&peer_pk).is_empty(),
                "Blocked peer should not be acceptable"
            );

            // Advance time and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Peer should be acceptable again after unblock
            assert!(
                !directory.acceptable(&peer_pk).is_empty(),
                "Peer should be acceptable after unblock"
            );
        });
    }

    #[test]
    fn test_blocked_peer_not_eligible() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();

            // Update with peer info
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![(Signed::Keyed(peer_info), ())]);

            // Reserve and connect to make peer Active (so info would be sharable)
            let reservation = directory.dial(&peer_pk);
            assert!(reservation.is_some(), "Should be able to dial peer");
            directory.connect(&peer_pk, true);

            // Verify info is sharable when connected
            assert!(
                directory
                    .peers
                    .get(&peer_pk)
                    .and_then(|record| record.sharable(&()))
                    .is_some(),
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
                directory
                    .peers
                    .get(&peer_pk)
                    .and_then(|record| record.sharable(&()))
                    .is_none(),
                "Blocked peer's info should not be sharable after disconnect"
            );

            // Advance time and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Info still not sharable because peer is not connected
            assert!(
                directory
                    .peers
                    .get(&peer_pk)
                    .and_then(|record| record.sharable(&()))
                    .is_none(),
                "Unblocked but disconnected peer's info should not be sharable"
            );
        });
    }

    #[test]
    fn test_bootstrapper_remains_persistent_after_blocking() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            // Add both peers to a set
            let peer_set: OrderedSet<_> = [peer_pk_1.clone(), peer_pk_2.clone()]
                .into_iter()
                .try_collect()
                .unwrap();
            directory.track(0, peer_set.into()).unwrap();

            // Update with peer info for both (use timestamp 0 to pass the epoch_millis filter)
            let peer_info_1 = create_info(&peer_signer_1, test_socket(), 0);
            let peer_info_2 =
                create_info(&peer_signer_2, SocketAddr::from(([9, 9, 9, 9], 9090)), 0);
            directory.update_peers(vec![
                (Signed::Keyed(peer_info_1), ()),
                (Signed::Keyed(peer_info_2), ()),
            ]);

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
                *infos[0].public_key(),
                peer_pk_2,
                "Returned info should be for peer 2"
            );
        });
    }

    #[test]
    fn test_reservation_rate_limits_redial() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![(Signed::Keyed(peer_info), ())]);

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );
            let suited = |suite: u8| Map::try_from([(peer.clone(), suite)]).unwrap().into();

            // Dial the peer under suite 1 and connect.
            directory.track(0, suited(1)).unwrap();
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 200)),
                1,
            )]);
            let (old, _) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(directory.connect(&peer, true), ConnectResult::Session);

            // Dial a replacement under suite 2 and connect it. The old connection then closes.
            directory.track(1, suited(2)).unwrap();
            context.sleep(cooldown * 2).await;
            let (new, _) = directory
                .dial(&peer)
                .expect("peer must reserve a replacement");
            assert_eq!(directory.connect(&peer, true), ConnectResult::Replacement);
            assert!(directory.release(old.metadata().clone(), old.id()));

            // Losing the replacement is the peer's first failed dial.
            assert!(directory.release(new.metadata().clone(), new.id()));
            let record = directory.peers.get(&peer).unwrap();
            assert!(record.want(&1, 1));
            assert!(!record.want(&1, 2));
        });
    }

    /// Checks that the replacement failures of a peer count only the replacements we dialed that
    /// were released while the peer kept its connection.
    #[test]
    fn test_replacement_failures_metric_counts_released_replacement_dials() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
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
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 200)),
                1,
            )]);
            let (first, _) = directory.dial(&peer).expect("peer must reserve");
            assert!(directory.release(first.metadata().clone(), first.id()));
            assert_eq!(failures(), None);

            // Dial the peer under suite 1 and connect.
            context.sleep(cooldown * 2).await;
            let (old, _) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(directory.connect(&peer, true), ConnectResult::Session);

            // A replacement we dialed under suite 2 is released next to the connection.
            directory.track(1, suited(2)).unwrap();
            context.sleep(cooldown * 2).await;
            let (failed, suite) = directory
                .dial(&peer)
                .expect("peer must reserve a replacement");
            assert_eq!(suite, 2);
            assert!(!directory.release(failed.metadata().clone(), failed.id()));
            assert_eq!(failures(), Some(1));

            // A replacement the peer dialed is released next to the connection.
            context.sleep(cooldown * 2).await;
            let inbound = directory
                .listen(&peer, 2)
                .expect("peer must reserve a replacement");
            assert!(!directory.release(inbound.metadata().clone(), inbound.id()));
            assert_eq!(failures(), Some(1));

            // A replacement we dialed becomes the connection and is released as one.
            context.sleep(cooldown * 2).await;
            let (new, _) = directory
                .dial(&peer)
                .expect("peer must reserve a replacement");
            assert_eq!(directory.connect(&peer, true), ConnectResult::Replacement);
            assert!(directory.release(old.metadata().clone(), old.id()));
            assert!(directory.release(new.metadata().clone(), new.id()));
            assert_eq!(failures(), Some(1));
        });
    }

    #[test]
    fn test_dialable_next_query_at_reflects_rate_limit() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![(Signed::Keyed(peer_info), ())]);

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![(Signed::Keyed(peer_info), ())]);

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![(Signed::Keyed(peer_info), ())]);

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.into()).unwrap();
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![(Signed::Keyed(peer_info), ())]);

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            // The dialer snapshots dialable peers while the peer is primary.
            let primary: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, primary.into()).unwrap();
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 0)),
                (),
            )]);
            assert_eq!(directory.dialable().peers, vec![peer_pk.clone()]);

            // The next set keeps the peer only as secondary and evicts the old set.
            directory
                .track(
                    1,
                    TrackedPeers::new(
                        OrderedSet::try_from([other_pk]).unwrap(),
                        OrderedSet::try_from([peer_pk.clone()]).unwrap(),
                    )
                    .into(),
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );

            // The dialer snapshots the peer while it advertises a dialable socket.
            let primary: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, primary.into()).unwrap();
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 0)),
                (),
            )]);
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
            directory.update_peers(vec![(Signed::Keyed(dns), ())]);
            assert!(directory.dialable().peers.is_empty());

            // A dial request from the stale snapshot must not hand out the disallowed ingress.
            assert!(directory.dial(&peer_pk).is_none());
        });
    }

    #[test]
    fn test_block_with_unbounded_duration_does_not_panic() {
        let runtime = deterministic::Runner::default();
        let signer = PrivateKey::from_seed(0);
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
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
                KnownSuites::default(),
                config,
                releaser,
            );
            let primary: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, primary.into()).unwrap();

            // A block that never expires must not overflow the expiry computation.
            assert!(directory.block(&peer_pk));
            assert!(!directory.eligible(&peer_pk));
        });
    }

    /// Returns a directory whose suites are `u8` values, tracking up to `max_sets` sets, for the
    /// local node `myself`.
    fn suited_directory(
        context: deterministic::Context,
        myself: Myself<PublicKey, u8>,
        max_sets: usize,
    ) -> Directory<deterministic::Context, PublicKey, u8> {
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NonZeroUsize::new(max_sets).unwrap(),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            block_duration: Duration::from_secs(100),
        };
        let releaser = new_releaser(context.child("releaser"));
        Directory::init(
            context.child("directory"),
            vec![],
            myself,
            KnownSuites::default(),
            config,
            releaser,
        )
    }

    /// Returns a peer set that registers each of `peers` under `suite`.
    fn suited_set(peers: &[&PublicKey], suite: u8) -> TrackedPeers<Map<PublicKey, u8>> {
        Map::from_iter_dedup(peers.iter().map(|peer| ((*peer).clone(), suite))).into()
    }

    /// Returns the bit vector for set `index` that knows every peer but `wanted`.
    fn wanting(
        directory: &Directory<deterministic::Context, PublicKey, u8>,
        index: u64,
        wanted: &PublicKey,
    ) -> types::BitVec {
        let primary = &directory.peer_sets[&index].primary;
        let mut bits = BitMap::zeroes(primary.len() as u64);
        for (i, peer) in primary.iter().enumerate() {
            bits.set(i as u64, peer != wanted);
        }
        types::BitVec { index, bits }
    }

    /// Returns the timestamps of the records `directory` shares for set `index` with a peer
    /// that wants `wanted`.
    fn shared(
        directory: &mut Directory<deterministic::Context, PublicKey, u8>,
        index: u64,
        wanted: &PublicKey,
    ) -> Vec<u64> {
        let bit_vec = wanting(directory, index, wanted);
        let infos = directory.infos(&bit_vec).unwrap();
        infos.iter().map(Signed::timestamp).collect()
    }

    /// Checks that records are held per suite and shared for a set only under the suite that set
    /// registers for the peer, and that evicting the last set that registers a suite drops the
    /// record held under it.
    #[test]
    fn test_records_are_held_and_shared_per_suite() {
        deterministic::Runner::default().start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let local = signer.public_key();
            let peer_signer = PrivateKey::from_seed(1);
            let peer = peer_signer.public_key();
            let myself = Myself::keyed(signer, NAMESPACE, test_socket(), 0);
            let mut directory = suited_directory(context.child("suited"), myself, 2);
            directory.track(0, suited_set(&[&local, &peer], 1)).unwrap();
            directory.track(1, suited_set(&[&local, &peer], 2)).unwrap();

            // Records are shared only once their timestamp has passed.
            context.sleep(Duration::from_secs(1)).await;

            // A record verified under suite 1 is held and, once connected, shared for set 0 alone.
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 10)),
                1,
            )]);
            let _reservation = directory.listen(&peer, 2).expect("peer must reserve");
            assert_eq!(directory.connect(&peer, false), ConnectResult::Session);
            assert_eq!(shared(&mut directory, 0, &peer), [10]);
            assert!(shared(&mut directory, 1, &peer).is_empty());

            // A newer record under suite 2 is shared for set 1, and set 0 keeps its own.
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 20)),
                2,
            )]);
            assert_eq!(shared(&mut directory, 0, &peer), [10]);
            assert_eq!(shared(&mut directory, 1, &peer), [20]);

            // Evicting set 0 drops the record held under suite 1 and refuses new ones under it.
            directory.track(2, suited_set(&[&local, &peer], 2)).unwrap();
            let record = directory.peers.get(&peer).unwrap();
            assert!(record.sharable(&1).is_none());
            assert_eq!(record.sharable(&2).unwrap().timestamp(), 20);
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 30)),
                1,
            )]);
            let record = directory.peers.get(&peer).unwrap();
            assert!(record.sharable(&1).is_none());
            assert_eq!(record.discovered().unwrap().timestamp(), 20);
        });
    }

    /// Returns the records `directory` shares for set `index` with a peer that wants `wanted`,
    /// as their timestamps and whether each verifies under its name.
    fn shared_as(
        directory: &mut Directory<deterministic::Context, PublicKey, u8>,
        index: u64,
        wanted: &PublicKey,
    ) -> Vec<(u64, bool)> {
        let bit_vec = wanting(directory, index, wanted);
        let infos = directory.infos(&bit_vec).unwrap();
        infos
            .iter()
            .map(|info| (info.timestamp(), matches!(info, Signed::Keyed(_))))
            .collect()
    }

    /// Checks that a record verified under the key its name is counts under every suite that
    /// names its peer by that key. Two sets register a peer under two such suites. One record
    /// makes the peer known to both, and each set shares it as a record that verifies under its
    /// name. A record of a peer the node does not track is dropped.
    #[test]
    fn test_keyed_record_is_held_under_every_keyed_suite() {
        deterministic::Runner::default().start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let local = signer.public_key();
            let peer_signer = PrivateKey::from_seed(1);
            let peer = peer_signer.public_key();
            let myself = Myself::keyed(signer, NAMESPACE, test_socket(), 0);
            let mut directory = suited_directory(context.child("suited"), myself, 2);
            directory.track(0, suited_set(&[&local, &peer], 1)).unwrap();
            directory.track(1, suited_set(&[&local, &peer], 2)).unwrap();

            // Records are shared only once their timestamp has passed.
            context.sleep(Duration::from_secs(1)).await;

            // One record makes the peer known to both sets.
            let stranger = PrivateKey::from_seed(2);
            directory.update_keyed(vec![
                create_info(&stranger, test_socket(), 10),
                create_info(&peer_signer, test_socket(), 10),
            ]);
            assert!(!directory.peers.contains_key(&stranger.public_key()));
            assert!(knows(&directory, 0, &peer));
            assert!(knows(&directory, 1, &peer));

            // Once connected, both sets share it as a record that verifies under its name.
            let _reservation = directory.listen(&peer, 2).expect("peer must reserve");
            assert_eq!(directory.connect(&peer, false), ConnectResult::Session);
            assert_eq!(shared_as(&mut directory, 0, &peer), [(10, true)]);
            assert_eq!(shared_as(&mut directory, 1, &peer), [(10, true)]);

            // An older record changes neither.
            directory.update_keyed(vec![create_info(&peer_signer, test_socket(), 5)]);
            assert_eq!(shared_as(&mut directory, 0, &peer), [(10, true)]);
            assert_eq!(shared_as(&mut directory, 1, &peer), [(10, true)]);
        });
    }

    /// Checks that a legacy keyed record is not stored under a named suite. A set that registers
    /// a named suite keeps asking for the peer, and shares the named record it receives as named.
    #[test]
    fn test_keyed_record_is_not_held_under_a_named_suite() {
        deterministic::Runner::default().start(|context| async move {
            // Even suite 0 is keyed (scheme == None). Odd suite 1 is named (scheme == Some(1)).
            let local_signer = PrivateKey::from_seed(9);
            let local = local_signer.public_key();
            let peer_signer = PrivateKey::from_seed(1);
            let peer = peer_signer.public_key();
            let myself = Myself {
                keys: Arc::new(types::Parity(types::Keyed(local_signer.clone()))),
                ..Myself::keyed(local_signer, NAMESPACE, test_socket(), 0)
            };
            let mut directory = suited_directory(context.child("suited"), myself, 2);
            directory.track(0, suited_set(&[&local, &peer], 0)).unwrap();
            directory.track(1, suited_set(&[&local, &peer], 1)).unwrap();
            context.sleep(Duration::from_secs(1)).await;

            // Connect the peer, so that each record held for it is shared.
            let _reservation = directory.listen(&peer, 0).expect("peer must reserve");
            assert_eq!(directory.connect(&peer, false), ConnectResult::Session);

            // A keyed record counts for the keyed set alone.
            directory.update_keyed(vec![create_info(&peer_signer, test_socket(), 10)]);
            assert!(knows(&directory, 0, &peer));
            assert!(!knows(&directory, 1, &peer));
            assert_eq!(shared_as(&mut directory, 0, &peer), [(10, true)]);
            assert!(shared_as(&mut directory, 1, &peer).is_empty());

            // A named record answers the named set and is shared as named.
            let label_signer = PrivateKey::from_seed(2);
            let label = types::NamedInfo::sign(
                peer.clone(),
                NAMESPACE,
                test_socket(),
                10,
                1,
                |namespace, message| label_signer.sign(namespace, message),
            );
            directory.update_peers(vec![(Signed::Named(label), 1)]);
            assert!(knows(&directory, 1, &peer));
            assert_eq!(shared_as(&mut directory, 0, &peer), [(10, true)]);
            assert_eq!(shared_as(&mut directory, 1, &peer), [(10, false)]);
        });
    }

    /// Returns whether `directory` knows `peer` in the bit vector of set `index`.
    fn knows(
        directory: &Directory<deterministic::Context, PublicKey, u8>,
        index: u64,
        peer: &PublicKey,
    ) -> bool {
        let position = directory.peer_sets[&index].primary.position(peer).unwrap();
        directory.peer_sets[&index]
            .primary
            .knowledge()
            .get(position as u64)
    }

    /// Returns a named record of `signer` at `socket`, attested at `timestamp` under `scheme`.
    fn named_info(
        signer: &PrivateKey,
        socket: SocketAddr,
        timestamp: u64,
        scheme: u8,
    ) -> Signed<PublicKey> {
        Signed::Named(types::NamedInfo::sign(
            signer.public_key(),
            NAMESPACE,
            socket,
            timestamp,
            scheme,
            |namespace, message| signer.sign(namespace, message),
        ))
    }

    /// Checks that each set knows a peer only through a record verified under the named suite it
    /// registers for it. A record under an older suite does not stop a later set from asking for
    /// the peer, before or after the older suite is evicted, and a record under the later suite
    /// makes the peer known and dialable.
    #[test]
    fn test_knowledge_follows_the_suite_of_each_set() {
        deterministic::Runner::default().start(|context| async move {
            // Odd suites 1 and 3 are named with distinct scheme bytes 1 and 3.
            let signer = PrivateKey::from_seed(0);
            let local = signer.public_key();
            let peer_signer = PrivateKey::from_seed(1);
            let peer = peer_signer.public_key();
            let myself = Myself {
                keys: Arc::new(types::Parity(types::Keyed(signer.clone()))),
                ..Myself::keyed(signer, NAMESPACE, test_socket(), 0)
            };
            let mut directory = suited_directory(context.child("suited"), myself, 2);

            // A record under suite 1 makes the peer known to the set that registers suite 1.
            directory.track(0, suited_set(&[&local, &peer], 1)).unwrap();
            directory.update_peers(vec![(named_info(&peer_signer, test_socket(), 10, 1), 1)]);
            assert!(knows(&directory, 0, &peer));
            assert!(knows(&directory, 0, &local));

            // A set that registers suite 3 asks for the peer, and still does once suite 1 is
            // evicted.
            directory.track(1, suited_set(&[&local, &peer], 3)).unwrap();
            assert!(knows(&directory, 0, &peer));
            assert!(!knows(&directory, 1, &peer));
            directory.track(2, suited_set(&[&local, &peer], 3)).unwrap();
            assert!(!knows(&directory, 1, &peer));
            assert!(!knows(&directory, 2, &peer));
            assert!(directory.dialable().peers.is_empty());

            // A record under suite 3 answers both sets and makes the peer dialable.
            directory.update_peers(vec![(named_info(&peer_signer, test_socket(), 20, 3), 3)]);
            assert!(knows(&directory, 1, &peer));
            assert!(knows(&directory, 2, &peer));
            assert_eq!(directory.dialable().peers, vec![peer]);
        });
    }

    /// Checks that a legacy keyed record survives a rollover between keyed suites. A record held
    /// under the suite of set 0 carries over when set 1 registers the peer under another keyed
    /// suite, so the peer stays known, dialable and sharable once set 0 is evicted.
    #[test]
    fn test_keyed_record_is_retained_across_keyed_rollover() {
        deterministic::Runner::default().start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let local = signer.public_key();
            let peer_signer = PrivateKey::from_seed(1);
            let peer = peer_signer.public_key();
            let myself = Myself::keyed(signer, NAMESPACE, test_socket(), 0);
            let mut directory = suited_directory(context.child("suited"), myself, 1);
            directory.track(0, suited_set(&[&local, &peer], 1)).unwrap();

            // Records are shared only once their timestamp has passed.
            context.sleep(Duration::from_secs(1)).await;

            // A keyed record is held under suite 1.
            directory.update_keyed(vec![create_info(&peer_signer, test_socket(), 10)]);
            assert!(knows(&directory, 0, &peer));

            // Set 1 registers the peer under keyed suite 2 and evicts set 0.
            let killed = directory.track(1, suited_set(&[&local, &peer], 2)).unwrap();
            assert!(killed.is_empty());
            assert!(directory.get_peer_set(0).is_none());
            let record = directory.peers.get(&peer).unwrap();
            assert_eq!(record.suites(), [2]);
            assert_eq!(record.discovered().unwrap().timestamp(), 10);
            assert!(knows(&directory, 1, &peer));
            assert_eq!(directory.dialable().peers, vec![peer.clone()]);

            // Once connected under suite 2, set 1 shares the record as keyed.
            let _reservation = directory.listen(&peer, 2).expect("peer must reserve");
            assert_eq!(directory.connect(&peer, false), ConnectResult::Session);
            assert_eq!(shared_as(&mut directory, 1, &peer), [(10, true)]);
        });
    }

    /// Checks that a bootstrapper's verified legacy keyed record carries over when the first
    /// tracked peer set registers the bootstrapper under a different legacy keyed suite.
    #[test]
    fn test_bootstrapper_keyed_record_is_retained_on_first_tracked_set() {
        deterministic::Runner::default().start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let local = signer.public_key();
            let boot_signer = PrivateKey::from_seed(1);
            let boot = boot_signer.public_key();
            let configured: Ingress = SocketAddr::from(([127, 0, 0, 1], 8000)).into();
            let verified_socket = SocketAddr::from(([127, 0, 0, 1], 9000));
            let verified: Ingress = verified_socket.into();
            let myself = Myself::keyed(signer, NAMESPACE, test_socket(), 0);
            let config = Config {
                allow_private_ips: true,
                allow_dns: true,
                max_sets: NZUsize!(2),
                dial_fail_limit: 1,
                peer_connection_cooldown: Duration::from_millis(100),
                block_duration: Duration::from_secs(100),
            };
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(
                context.child("directory"),
                vec![(boot.clone(), configured, 1)],
                myself,
                KnownSuites::default(),
                config,
                releaser,
            );

            // Receive a verified legacy record for the bootstrapper while only its fallback suite
            // is active.
            directory.update_keyed(vec![create_info(&boot_signer, verified_socket, 10)]);
            assert_eq!(directory.peers[&boot].ingress(), Some(&verified));

            // The first tracked set replaces the fallback suite 1 with legacy keyed suite 2.
            let _ = directory.track(0, suited_set(&[&local, &boot], 2)).unwrap();
            let record = directory.peers.get(&boot).unwrap();
            assert_eq!(record.suites(), [2]);
            assert_eq!(record.ingress(), Some(&verified));
            assert_eq!(record.discovered().unwrap().timestamp(), 10);
            assert!(knows(&directory, 0, &boot));
        });
    }

    /// Keys whose every suite is named with the one scheme byte 7.
    struct SharedScheme;

    impl Records<PublicKey, u8> for SharedScheme {
        fn max_signature_size(&self) -> usize {
            <Signature as FixedSize>::SIZE
        }

        fn sign(&self, _: &u8, _: &[u8], _: &[u8]) -> Option<IoBuf> {
            None
        }

        fn verify(&self, _: &PublicKey, _: &u8, _: &[u8], _: &[u8], _: &[u8]) -> bool {
            false
        }

        fn scheme(&self, _: &u8) -> Option<u8> {
            Some(7)
        }

        fn keyed_signature_size(&self) -> Option<usize> {
            None
        }

        fn verify_keyed(&self, _: &PublicKey, _: &[u8], _: &[u8], _: &[u8]) -> bool {
            false
        }
    }

    /// Checks that tracking a peer under two distinct named suites that share a scheme byte
    /// panics, since a named record could not tell which of them it was signed under.
    #[test]
    #[should_panic(expected = "distinct scheme bytes")]
    fn test_named_suites_sharing_a_scheme_panic() {
        deterministic::Runner::default().start(|context| async move {
            let local = PrivateKey::from_seed(0).public_key();
            let peer = PrivateKey::from_seed(1).public_key();
            let myself = Myself {
                public_key: local,
                ingress: test_socket().into(),
                timestamp: 0,
                namespace: NAMESPACE.to_vec(),
                keys: Arc::new(SharedScheme),
            };
            let mut directory = suited_directory(context.child("suited"), myself, 2);
            directory.track(0, suited_set(&[&peer], 1)).unwrap();
            directory.track(1, suited_set(&[&peer], 2)).unwrap();
        });
    }

    /// Checks that a peer that attested again is asked for under every suite it is held under.
    /// Records of a peer are held under two suites at its old address. A newer record under one
    /// suite, at a new address, makes the set of the other suite ask for the peer. Once a newer
    /// record under that suite arrives and the first suite is evicted, the peer is dialed at the
    /// new address.
    #[test]
    fn test_newer_record_asks_under_the_other_suites() {
        deterministic::Runner::default().start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let local = signer.public_key();
            let peer_signer = PrivateKey::from_seed(1);
            let peer = peer_signer.public_key();
            let myself = Myself::keyed(signer, NAMESPACE, test_socket(), 0);
            let mut directory = suited_directory(context.child("suited"), myself, 2);
            directory.track(1, suited_set(&[&local, &peer], 1)).unwrap();
            directory.track(2, suited_set(&[&local, &peer], 2)).unwrap();

            // Both suites hold a record at the old address.
            let old = SocketAddr::from(([8, 8, 8, 8], 1000));
            let new = SocketAddr::from(([8, 8, 4, 4], 2000));
            let record = create_info(&peer_signer, old, 10);
            directory.update_peers(vec![
                (Signed::Keyed(record.clone()), 1),
                (Signed::Keyed(record), 2),
            ]);
            assert!(knows(&directory, 1, &peer));
            assert!(knows(&directory, 2, &peer));

            // The peer restarts at a new address and greets under suite 2. The set of suite 1
            // now asks for it.
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, new, 20)), 2)]);
            assert!(knows(&directory, 2, &peer));
            assert!(!knows(&directory, 1, &peer));

            // A newer record under suite 1 answers it.
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, new, 20)), 1)]);
            assert!(knows(&directory, 1, &peer));

            // Once suite 2 is evicted, the peer is dialed at the new address.
            directory.track(3, suited_set(&[&local, &peer], 1)).unwrap();
            directory.track(4, suited_set(&[&local, &peer], 1)).unwrap();
            let ingress = directory.peers.get(&peer).unwrap().ingress().cloned();
            assert_eq!(ingress, Some(Ingress::Socket(new)));
        });
    }

    /// Checks that a tracked peer set overrides a bootstrapper's configured suite while active,
    /// and evicting the last set that names it restores the configured suite, whether the set
    /// named it as a primary or as a secondary peer. The eviction also drops the last record held
    /// for the bootstrapper, which restores its configured address.
    #[rstest]
    #[case::primary(false)]
    #[case::secondary(true)]
    fn test_bootstrapper_falls_back_to_configured_suite_on_eviction(#[case] secondary: bool) {
        deterministic::Runner::default().start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let local = signer.public_key();
            let boot_signer = PrivateKey::from_seed(1);
            let boot = boot_signer.public_key();
            let other = PrivateKey::from_seed(2).public_key();
            let configured = SocketAddr::from(([8, 8, 8, 8], 1000));
            let config = Config {
                allow_private_ips: true,
                allow_dns: true,
                max_sets: NZUsize!(1),
                dial_fail_limit: 1,
                peer_connection_cooldown: Duration::from_millis(100),
                block_duration: Duration::from_secs(100),
            };
            let myself = Myself::keyed(signer, NAMESPACE, test_socket(), 0);
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, PublicKey, u8>::init(
                context.child("directory"),
                vec![(boot.clone(), configured.into(), 2)],
                myself,
                KnownSuites::default(),
                config,
                releaser,
            );

            // No tracked set names it, so it is reached under its configured suite.
            assert_eq!(directory.acceptable(&boot), [2]);
            assert_eq!(directory.dialable().peers, vec![boot.clone()]);

            // A set names it under suite 7. The set overrides the bootstrapper suite.
            let boot_map = Map::try_from([(boot.clone(), 7)]).unwrap();
            let me = Map::try_from([(local.clone(), 2)]).unwrap();
            let set = if secondary {
                TrackedPeers::new(me, boot_map)
            } else {
                TrackedPeers::new(boot_map, me)
            };
            directory.track(0, set).unwrap();
            assert_eq!(directory.acceptable(&boot), [7]);
            let (reservation, suite) = directory.dial(&boot).expect("bootstrapper must reserve");
            assert_eq!(suite, 7);
            assert_eq!(directory.connect(&boot, true), ConnectResult::Session);
            let greeting = create_info(&boot_signer, test_socket(), 10);
            directory.update_peers(vec![(Signed::Keyed(greeting.clone()), 7)]);
            assert_eq!(
                directory.peers.get(&boot).unwrap().ingress(),
                Some(&greeting.ingress)
            );
            directory.release(reservation.metadata().clone(), reservation.id());

            // Evicting that set restores the configured bootstrapper suite and address.
            directory
                .track(1, suited_set(&[&local, &other], 2))
                .unwrap();
            context.sleep(Duration::from_secs(1)).await;
            assert_eq!(directory.acceptable(&boot), [2]);
            let record = directory.peers.get(&boot).unwrap();
            assert_eq!(record.ingress(), Some(&Ingress::Socket(configured)));
            let (_reservation, suite) = directory.dial(&boot).expect("bootstrapper must reserve");
            assert_eq!(suite, 2);
        });
    }

    /// Checks that a peer is dialed at the record held under the suite of its latest set, even if
    /// a record under an older suite is newer, and at the newest record otherwise.
    #[test]
    fn test_dial_address_prefers_the_latest_suite() {
        deterministic::Runner::default().start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let peer_signer = PrivateKey::from_seed(1);
            let peer = peer_signer.public_key();
            let myself = Myself::keyed(signer, NAMESPACE, test_socket(), 0);
            let mut directory = suited_directory(context.child("suited"), myself, 2);
            directory.track(0, suited_set(&[&peer], 1)).unwrap();
            directory.track(1, suited_set(&[&peer], 2)).unwrap();

            // Only an older suite holds a record.
            let old = SocketAddr::from(([8, 8, 8, 8], 1000));
            let latest = SocketAddr::from(([8, 8, 4, 4], 2000));
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, old, 30)), 1)]);
            let ingress = |directory: &Directory<_, _, u8>| {
                directory.peers.get(&peer).unwrap().ingress().cloned()
            };
            assert_eq!(ingress(&directory), Some(Ingress::Socket(old)));

            // An older record under the latest suite takes over.
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, latest, 20)),
                2,
            )]);
            assert_eq!(ingress(&directory), Some(Ingress::Socket(latest)));
            let (reservation, suite) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(suite, 2);
            let Metadata::Dialer(_, ingress) = reservation.metadata() else {
                panic!("dial must reserve as the dialer");
            };
            assert_eq!(ingress, &Ingress::Socket(latest));
        });
    }

    /// Keys of a node whose suite `s` gives every peer the key of seed `s`. The node holds the
    /// keys of seeds 1 and 2, and has no configuration for other suites. Counts the signatures it
    /// makes.
    struct Seeded(Arc<std::sync::atomic::AtomicUsize>);

    impl Records<PublicKey, u8> for Seeded {
        fn max_signature_size(&self) -> usize {
            <Signature as FixedSize>::SIZE
        }

        fn sign(&self, suite: &u8, namespace: &[u8], message: &[u8]) -> Option<IoBuf> {
            let seed = match suite {
                1 | 2 => u64::from(*suite),
                _ => return None,
            };
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let signature = PrivateKey::from_seed(seed).sign(namespace, message);
            Some(signature.encode().into())
        }

        fn verify(
            &self,
            _: &PublicKey,
            suite: &u8,
            namespace: &[u8],
            message: &[u8],
            signature: &[u8],
        ) -> bool {
            let key = PrivateKey::from_seed(u64::from(*suite)).public_key();
            Signature::decode(Copying(signature))
                .is_ok_and(|signature| key.verify(namespace, message, &signature))
        }

        fn scheme(&self, suite: &u8) -> Option<u8> {
            matches!(suite, 1 | 2).then_some(*suite)
        }

        fn keyed_signature_size(&self) -> Option<usize> {
            None
        }

        fn verify_keyed(&self, _: &PublicKey, _: &[u8], _: &[u8], _: &[u8]) -> bool {
            false
        }
    }

    /// Checks that the local record is signed once per suite a set registers for the local node,
    /// cached until that set is evicted, and that a greeting is signed for its connection's suite.
    #[test]
    fn test_local_record_is_signed_per_suite() {
        deterministic::Runner::default().start(|context| async move {
            let local = PrivateKey::from_seed(0).public_key();
            let peer = PrivateKey::from_seed(9).public_key();
            let signs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let keys = Arc::new(Seeded(signs.clone()));
            let myself = Myself {
                public_key: local.clone(),
                ingress: test_socket().into(),
                timestamp: 0,
                namespace: NAMESPACE.to_vec(),
                keys: keys.clone(),
            };
            let mut directory = suited_directory(context.child("suited"), myself, 2);
            for suite in 1..=2 {
                let index = u64::from(suite);
                directory
                    .track(index, suited_set(&[&local, &peer], suite))
                    .unwrap();
            }

            let verify_named = |signed: &Signed<PublicKey>, suite: u8| {
                let Signed::Named(info) = signed else {
                    return false;
                };
                if info.scheme != suite {
                    return false;
                }
                let msg = types::NamedInfo::payload(
                    &info.public_key,
                    &info.ingress,
                    info.timestamp,
                    info.scheme,
                );
                keys.verify(
                    &info.public_key,
                    &suite,
                    &types::named_namespace(NAMESPACE),
                    msg.as_ref(),
                    info.signature.as_ref(),
                )
            };

            // Each set shares the local record signed for its own suite.
            let record = |directory: &mut Directory<_, _, u8>, index| {
                let bit_vec = wanting(directory, index, &local);
                let mut infos = directory.infos(&bit_vec).unwrap();
                assert!(infos.len() <= 1);
                infos.pop()
            };
            let first = record(&mut directory, 1).unwrap();
            assert!(verify_named(&first, 1));
            assert!(!verify_named(&first, 2));
            let second = record(&mut directory, 2).unwrap();
            assert!(verify_named(&second, 2));

            // Each suite was signed once and cached.
            let signed = signs.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(signed, 2);
            assert!(record(&mut directory, 1).is_some());
            assert!(record(&mut directory, 2).is_some());
            assert_eq!(signs.load(std::sync::atomic::Ordering::Relaxed), signed);

            // A greeting is signed for the suite of its connection.
            let greeting = directory.greeting(&2).unwrap();
            assert!(verify_named(&greeting, 2));
            assert!(directory.greeting(&3).is_none());

            // Evicting the set of a suite drops the record held for it.
            directory.track(3, suited_set(&[&local, &peer], 2)).unwrap();
            let record = directory.peers.get(&local).unwrap();
            assert!(record.sharable(&1).is_none());
            assert!(record.sharable(&2).is_some());
        });
    }

    #[test]
    fn test_init_syncs_known_suites_for_bootstrappers() {
        struct NamedSuite;
        impl Records<PublicKey, u8> for NamedSuite {
            fn max_signature_size(&self) -> usize {
                <Signature as FixedSize>::SIZE
            }
            fn sign(&self, _: &u8, _: &[u8], _: &[u8]) -> Option<IoBuf> {
                None
            }
            fn verify(&self, _: &PublicKey, _: &u8, _: &[u8], _: &[u8], _: &[u8]) -> bool {
                false
            }
            fn scheme(&self, suite: &u8) -> Option<u8> {
                (*suite != 0).then_some(*suite)
            }
            fn keyed_signature_size(&self) -> Option<usize> {
                None
            }
            fn verify_keyed(&self, _: &PublicKey, _: &[u8], _: &[u8], _: &[u8]) -> bool {
                false
            }
        }

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let local = PrivateKey::from_seed(0);
            let bootstrapper = PrivateKey::from_seed(1).public_key();
            let myself = Myself {
                public_key: local.public_key(),
                ingress: test_socket().into(),
                timestamp: 0,
                namespace: NAMESPACE.to_vec(),
                keys: Arc::new(NamedSuite),
            };
            let known = KnownSuites::default();
            let _directory = Directory::init(
                context.child("directory"),
                vec![(bootstrapper.clone(), test_socket().into(), 2u8)],
                myself,
                known.clone(),
                Config {
                    allow_private_ips: true,
                    allow_dns: true,
                    max_sets: NZUsize!(2),
                    dial_fail_limit: 1,
                    block_duration: Duration::from_secs(10),
                    peer_connection_cooldown: Duration::from_secs(1),
                },
                new_releaser(context.child("releaser")),
            );

            assert_eq!(known.read().get(&bootstrapper), Some(&vec![(2u8, 2u8)]));
        });
    }
}
