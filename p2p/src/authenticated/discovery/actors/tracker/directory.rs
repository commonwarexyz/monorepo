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
    sync::Arc,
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

    /// The time a listener with the handshake quotas of the local node takes to admit another
    /// handshake from one address. A peer with several pairs to dial is not dialed again
    /// sooner after a dial of it failed ([Directory::dial]).
    pub handshake_interval: Duration,

    /// Duration after which a blocked peer is allowed to reconnect.
    pub block_duration: Duration,
}

/// Represents a collection of records for all peers.
pub struct Directory<E: Rng + Clock + RuntimeMetrics, N: Array, S> {
    context: E,

    /// The local node's address, signed for an own suite on demand.
    myself: Myself<N, S>,

    /// The local record signed under each own suite used so far, signed on first use and kept
    /// for the life of the process.
    signed: Vec<(S, Signed<N>)>,

    /// Tells which suites can be the two suites of one connection.
    pairs: Pairs<S>,

    /// The latest suite of each protocol a peer set registered for the local node, kept after
    /// its set is evicted. Suites that pair with each other are one protocol.
    last: Vec<S>,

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

    /// Minimum duration between the end of a failed dial of a peer with several pairs to dial
    /// and its next dial.
    handshake_interval: Duration,

    /// The records of all peers.
    peers: HashMap<N, Record<N, S>>,

    /// Primary and secondary peer sets indexed by peer set ID.
    ///
    /// Primary entries carry each peer's suite alongside its knowledge bit. Secondaries do not
    /// participate in BitVec knowledge gossip and are stored as plain ordered sets.
    peer_sets: BTreeMap<u64, PeerSetsAtIndex<N, S>>,

    /// The suites of every tracked peer set, shared with peer actors for stateless record
    /// verification.
    known: KnownSuites<N, S>,

    /// Tracks blocked peers and their unblock time. This is the source of truth for
    /// whether a peer is blocked, persisting even if the peer record is deleted.
    blocked: PrioritySet<N, SystemTime>,

    /// The releaser for the tracker actor.
    releaser: Releaser<N, S>,

    /// Number of reservations granted. Used as the next reservation ID.
    reservations: u64,

    /// The metrics for the records.
    metrics: Metrics<N>,
}

impl<E: Spawner + Rng + Clock + RuntimeMetrics, N: Array, S: Suite> Directory<E, N, S> {
    /// Create a new set of records using the given bootstrappers and local node information.
    ///
    /// Each bootstrapper comes with its configured address and suite. A tracked peer set that
    /// names a bootstrapper replaces its suite. The bootstrapper keeps the suite of the latest set
    /// that named it after that set is evicted. Its configured suite applies until a set first
    /// names it.
    pub fn init(
        context: E,
        bootstrappers: Vec<(N, Ingress, S)>,
        myself: Myself<N, S>,
        known: KnownSuites<N, S>,
        cfg: Config,
        releaser: Releaser<N, S>,
        pairs: Pairs<S>,
    ) -> Self {
        // Create the list of peers and add the bootstrappers.
        let mut peers = HashMap::new();
        for (peer, ingress, suite) in bootstrappers {
            peers.insert(peer, Record::bootstrapper(ingress, suite));
        }

        // Add myself to the list of peers.
        // Overwrites the entry if myself is also a bootstrapper.
        peers.insert(myself.name.clone(), Record::myself());

        // Other initialization.
        let metrics = Metrics::init(&context);
        let _ = metrics.tracked.try_set(peers.len() - 1); // Exclude self

        Self {
            context,
            myself,
            signed: Vec::new(),
            pairs,
            last: Vec::new(),
            allow_private_ips: cfg.allow_private_ips,
            allow_dns: cfg.allow_dns,
            max_sets: cfg.max_sets,
            dial_fail_limit: cfg.dial_fail_limit,
            block_duration: cfg.block_duration,
            peer_connection_cooldown: cfg.peer_connection_cooldown,
            handshake_interval: cfg.handshake_interval,
            peers,
            peer_sets: BTreeMap::new(),
            known,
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
    pub fn release(&mut self, metadata: Metadata<N>, id: u64) -> bool {
        let peer = metadata.name();
        let Some(record) = self.peers.get_mut(peer) else {
            return false;
        };

        // A dial ends when its reservation is released, whatever made it end.
        if matches!(metadata, Metadata::Dialer(..)) {
            record.dial_ended(id, self.context.current());
        }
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
    pub fn connect(&mut self, peer: &N, own: S, dialer: bool) -> ConnectResult {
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
            let peer = info.name().clone();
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
            let peer = info.name.clone();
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

        // Track each primary and secondary in `self.peers`.
        let mut kill_peers = Vec::new();
        let mut affected = Vec::new();
        for (primary, suite) in peers.primary.iter_pairs() {
            self.register_peer(index, primary, suite, Record::increment_primary);
            affected.push(primary.clone());
        }
        for secondary in secondary_deduped.iter() {
            let suite = peers.secondary.get_value(secondary).unwrap();
            self.register_peer(index, secondary, suite, Record::increment_secondary);
            affected.push(secondary.clone());
        }

        // The suite of every name of the set, as peer actors read it. A name in both lists
        // keeps its primary suite.
        let shared: HashMap<N, S> = peers
            .secondary
            .iter_pairs()
            .chain(peers.primary.iter_pairs())
            .map(|(peer, suite)| (peer.clone(), suite.clone()))
            .collect();

        // Create and store the new peer sets.
        self.peer_sets.insert(
            index,
            PeerSetsAtIndex {
                primary: BitSet::new(peers.primary),
                secondary: secondary_deduped,
            },
        );

        // Remove oldest tracked peer sets if necessary.
        let mut evicted = Vec::new();
        while self.peer_sets.len() > self.max_sets.get() {
            let (index, sets) = self.peer_sets.pop_first().unwrap();
            debug!(index, "removed oldest tracked peer sets");
            evicted.push(index);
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

        // Share the new set and drop the evicted ones under one write lock. A peer actor reads
        // a set under one read lock, so it sees each set whole or not at all.
        {
            let mut known = self.known.write();
            known.insert(index, Arc::new(shared));
            for evicted in &evicted {
                known.remove(evicted);
            }
        }

        // Refresh knowledge bits once per affected peer.
        let affected = OrderedSet::from_iter_dedup(affected);
        for peer in affected.iter() {
            self.update_knowledge(peer);
        }

        // Start each peer whose dial order this registration changed again at its preferred
        // pair. The suites of the local node are part of every order.
        let own = self.local().own.to_vec();
        let local = Local::new(&own, &self.last, self.pairs);
        for record in self.peers.values_mut() {
            record.reorder(&local);
        }

        Some(OrderedSet::from_iter_dedup(kill_peers))
    }

    /// Registers `suite` for `peer` at set `index`, creating its record if needed, and bumps
    /// the set counter `count` of the record.
    ///
    /// A registration closes no connection. A peer only gains a suite it is accepted under, and
    /// a connection of a bootstrapper is never stale on account of its suite.
    fn register_peer(&mut self, index: u64, peer: &N, suite: &S, count: fn(&mut Record<N, S>)) {
        let record = self.peers.entry(peer.clone()).or_insert_with(|| {
            self.metrics.tracked.inc();
            Record::unknown()
        });
        let keyed = self
            .myself
            .keys
            .scheme(suite)
            .is_none()
            .then(|| record.keyed_record().cloned())
            .flatten();
        record.register(index, suite.clone());
        if let Some(keyed) = keyed {
            record.update(suite.clone(), keyed);
        }
        count(record);
        if *peer == self.myself.name {
            remember(self.pairs, &mut self.last, suite);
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
    /// Returns the reservation with the pair to dial it under: the next candidate in
    /// dial order ([Record::target]). That is the preferred pair first, an older pair that a
    /// tracked set registers for both nodes after each failed dial, and for a connected peer
    /// only a pair ahead of the one it is connected under, to replace that connection.
    ///
    /// Returns `None` if the peer is not dialable or cannot be reserved. The dialer works from a
    /// [Self::dialable] snapshot that may predate changes to the peer's record. So a peer with
    /// several pairs to dial is checked again here: its dial waits for the handshake interval
    /// from the end of its last failed dial ([Record::held]). A dial that waits reserves
    /// nothing and leaves the pair that is next in place.
    pub fn dial(&mut self, peer: &N) -> Option<(Reservation<N, S>, Pair<S>)> {
        // The reservation enforces the cooldown.
        let record = self.peers.get(peer)?;
        let local = self.local();
        let pair = record.outbound(self.allow_private_ips, self.allow_dns, &local)?;
        if record.held(self.context.current(), self.handshake_interval, &local) {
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
    pub fn listen(
        &mut self,
        peer: &N,
        pair: Pair<S>,
        decision: &Decision<S>,
    ) -> Option<Reservation<N, S>> {
        // Reserve checks the pair under what the listener admitted before the handshake,
        // without ranking it again, and enforces cooldown.
        self.reserve(Metadata::Listener(peer.clone()), pair, Some(decision))
    }

    /// Asks what the listener would be told for the peer and reserves a handshake under `pair`
    /// under that answer, as a listener does when no time passes between the two.
    #[cfg(test)]
    pub fn accept(&mut self, peer: &N, pair: Pair<S>) -> Option<Reservation<N, S>> {
        let decision = self.acceptable(peer);
        self.listen(peer, pair, &decision)
    }

    /// Returns the bit vector to send to `peer` for a random tracked set.
    pub fn get_random_bit_vec(&mut self, peer: &N) -> Option<types::BitVec> {
        let (&index, _) = self.peer_sets.iter().choose(&mut self.context)?;
        Some(self.bit_vec(index, peer))
    }

    /// Only the peer itself can sign a fresh record. Clear its bit in the copy sent to it
    /// so that other peers keep seeing the record as known.
    fn bit_vec(&self, index: u64, peer: &N) -> types::BitVec {
        let primary = &self.peer_sets[&index].primary;
        let mut bits = primary.knowledge();
        if let Some(position) = primary.position(peer)
            && self
                .peers
                .get(peer)
                .is_some_and(|record| record.outdated(primary.suite(position)))
        {
            bits.set(position as u64, false);
        }
        types::BitVec { index, bits }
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

    /// Returns the local record signed for a connection the local node authenticated under the
    /// own suite `own`, or `None` if the handshake does not hold the key `own` names.
    ///
    /// The peer verifies the record under the key it authenticated the local node with, which
    /// is the key `own` names. The record is the one shared in gossip for a peer set that
    /// registers `own` for the local node.
    pub fn greeting(&mut self, own: &S) -> Option<Signed<N>> {
        local_record(&self.myself, &mut self.signed, own)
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
        let (myself, signed, peers_map) = (&self.myself, &mut self.signed, &self.peers);
        let mut peers = Vec::new();
        for ((peer, suite), known) in entry.primary.iter_pairs().zip(bit_vec.bits.iter()) {
            // Only consider peers that the requester wants
            if known {
                continue;
            }
            // Share only a record held under the suite this set registers for the peer. The local
            // record is signed with the key that suite names, and skipped if this node does not
            // hold it.
            let info = if *peer == myself.name {
                local_record(myself, signed, suite)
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
    ///
    /// A peer with several pairs to dial also waits for the handshake interval from the end of
    /// its last failed dial ([Record::dialable]).
    pub fn dialable(&self) -> Dialable<N> {
        let now = self.context.current();
        let local = self.local();
        let mut next_query_at: Option<SystemTime> = None;
        let mut peers = Vec::new();
        for (peer, record) in &self.peers {
            if let Some(blocked_until) = self.blocked.get(peer).filter(|t| *t > now) {
                next_query_at = earliest(next_query_at, blocked_until);
                continue;
            }
            match record.dialable(
                now,
                self.handshake_interval,
                self.allow_private_ips,
                self.allow_dns,
                &local,
            ) {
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
    /// ```text
    ///   peer            admitted
    ///   -------------   -----------------------------------------------------------------
    ///   no connection   every suite a tracked set registers for it (or the suite of a
    ///                   bootstrapper no tracked set names), under any own key
    ///   connected       exactly the candidate pairs preferred over the pair of the
    ///                   connection, to replace it. Also each newer suite of the peer that
    ///                   no tracked set names the local node under, under any own key.
    ///                   None while the cooldown runs
    /// ```
    pub fn acceptable(&self, peer: &N) -> Decision<S> {
        let refused = Decision {
            live: None,
            pairs: Vec::new(),
        };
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
    fn reserve(
        &mut self,
        metadata: Metadata<N>,
        pair: Pair<S>,
        decision: Option<&Decision<S>>,
    ) -> Option<Reservation<N, S>> {
        let peer = metadata.name();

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

/// Returns the local record for the own suite `own` from `signed`, signing it with the key
/// `own` names on first use.
///
/// Returns `None` and caches nothing if the handshake does not hold that key.
fn local_record<N: Array, S: Clone + PartialEq + 'static>(
    myself: &Myself<N, S>,
    signed: &mut Vec<(S, Signed<N>)>,
    own: &S,
) -> Option<Signed<N>> {
    if let Some((_, record)) = signed.iter().find(|(held, _)| held == own) {
        return Some(record.clone());
    }
    let record = myself.sign(own)?;
    signed.push((own.clone(), record.clone()));
    Some(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticated::discovery::{Records, actors::tracker::ingress, types};
    use commonware_actor::mailbox;
    use commonware_codec::{Copying, DecodeExt as _, Encode as _, FixedSize};
    use commonware_cryptography::{
        ChaCha20Poly1305, Signer, Verifier as _, ed25519,
        secp256r1::standard::{PrivateKey, PublicKey, Signature},
    };
    use commonware_cryptography_ml_dsa as ml_dsa;
    use commonware_runtime::{Clock, IoBuf, Runner, Supervisor as _, deterministic};
    use commonware_stream::{
        SakeCups, SakeCupsSuite,
        cups::{self, Cups},
        sake::{Sake, X25519},
    };
    use commonware_utils::{
        NZUsize, SystemTimeExt, TryCollect,
        bitmap::BitMap,
        hostname,
        ordered::{Map, Set as OrderedSet},
    };
    use rstest::rstest;
    use std::{net::SocketAddr, sync::Arc};

    const NAMESPACE: &[u8] = b"test";

    /// Returns the pair of a connection the listener answered: the peer authenticated under
    /// `suite` and the local node under the same suite.
    fn inbound<S: Clone>(suite: S) -> Pair<S> {
        Pair {
            own: Some(suite.clone()),
            peer: suite,
        }
    }

    /// Registers peers with the unit suite of a network without suites.
    trait Unit<N: Array> {
        fn unit(self) -> TrackedPeers<Map<N, ()>>;
    }

    impl<N: Array, T: Into<crate::PeerSet<N, ()>>> Unit<N> for T {
        fn unit(self) -> TrackedPeers<Map<N, ()>> {
            self.into().into_inner()
        }
    }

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

    fn new_releaser<C: commonware_cryptography::PublicKey, S: Send + 'static>(
        metrics: impl commonware_runtime::Metrics,
    ) -> Releaser<C, S> {
        let (tx, _rx) = mailbox::new::<ingress::Message<C, S>>(metrics, NZUsize!(1024));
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
            assert_eq!(reservation.metadata().name(), &peer_1);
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(2),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
        let unknown_pk = PrivateKey::from_seed(99).public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
        let config = Config {
            allow_private_ips: false,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );
            let peer_set: OrderedSet<_> = [pk_1.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();

            let _reservation = directory
                .accept(&pk_1, inbound(()))
                .expect("peer must reserve");
            let connected_at: i64 = context.current().epoch_millis().try_into().unwrap();
            directory.connect(&pk_1, (), false);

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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();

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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();

            // Update with peer info
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![(Signed::Keyed(peer_info), ())]);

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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
        let peer_pk = PrivateKey::from_seed(1).public_key();
        let block_duration = Duration::from_secs(100);
        let config = Config {
            allow_private_ips: true,
            allow_dns: true,
            max_sets: NZUsize!(3),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

            // Add peer to a set
            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();

            // Update with peer info
            let peer_info = create_info(&peer_signer, test_socket(), 200);
            directory.update_peers(vec![(Signed::Keyed(peer_info), ())]);

            // Reserve and connect to make peer Active (so info would be sharable)
            let reservation = directory.dial(&peer_pk);
            assert!(reservation.is_some(), "Should be able to dial peer");
            directory.connect(&peer_pk, (), true);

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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
            directory.update_peers(vec![
                (Signed::Keyed(peer_info_1), ()),
                (Signed::Keyed(peer_info_2), ()),
            ]);

            // Connect both peers to make them Active (sharable)
            let reservation_1 = directory.dial(&peer_pk_1);
            assert!(reservation_1.is_some());
            directory.connect(&peer_pk_1, (), true);

            let reservation_2 = directory.dial(&peer_pk_2);
            assert!(reservation_2.is_some());
            directory.connect(&peer_pk_2, (), true);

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
                *infos[0].name(),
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );
            let suited = |suite: u8| Map::try_from([(peer.clone(), suite)]).unwrap().into();

            // Dial the peer under suite 1 and connect.
            directory.track(0, suited(1)).unwrap();
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 200)),
                1,
            )]);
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
            handshake_interval: Duration::ZERO,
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

            let peer_set: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, peer_set.unit()).unwrap();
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

            // The dialer snapshots dialable peers while the peer is primary.
            let primary: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, primary.unit()).unwrap();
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
        let my_info = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
        let peer_signer = PrivateKey::from_seed(1);
        let peer_pk = peer_signer.public_key();
        let config = Config {
            allow_private_ips: false,
            allow_dns: false,
            max_sets: NZUsize!(1),
            dial_fail_limit: 1,
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );

            // The dialer snapshots the peer while it advertises a dialable socket.
            let primary: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, primary.unit()).unwrap();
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
            handshake_interval: Duration::ZERO,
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
                |_, _| true,
            );
            let primary: OrderedSet<_> = [peer_pk.clone()].into_iter().try_collect().unwrap();
            directory.track(0, primary.unit()).unwrap();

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
            handshake_interval: Duration::ZERO,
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
            |_, _| true,
        )
    }

    /// Returns a peer set that registers each of `peers` under `suite`.
    fn suited_set(peers: &[&PublicKey], suite: u8) -> TrackedPeers<Map<PublicKey, u8>> {
        Map::from_iter_dedup(peers.iter().map(|peer| ((*peer).clone(), suite))).into()
    }

    /// Returns the bit vector for set `index` that knows every peer but `wanted`.
    fn wanting<N: Array, S: Suite>(
        directory: &Directory<deterministic::Context, N, S>,
        index: u64,
        wanted: &N,
    ) -> types::BitVec {
        let primary = &directory.peer_sets[&index].primary;
        let mut bits = BitMap::zeroes(primary.len() as u64);
        for (i, peer) in primary.iter().enumerate() {
            bits.set(i as u64, peer != wanted);
        }
        types::BitVec { index, bits }
    }

    /// Checks that the local node shares its own record for a set only if it holds the key that
    /// set registers for it. Two tracked sets register the local node under two keys that share a
    /// scheme byte, and the node holds only one of them, the new key or the old one. The set of
    /// the other key gets no local record. Every record shared verifies at a peer that tracks
    /// both sets, which therefore keeps its connection.
    #[rstest]
    #[case::after_the_change(true)]
    #[case::before_the_change(false)]
    fn test_local_record_is_shared_only_under_a_held_key(#[case] holds_new: bool) {
        type MlDsa = ml_dsa::PrivateKey<ml_dsa::MlDsa65>;
        type Keys = SakeCups<ed25519::PublicKey, ChaCha20Poly1305>;

        deterministic::Runner::default().start(|context| async move {
            let keys = |seed: u64, ml_dsa: MlDsa| -> Keys {
                let ed25519 = ed25519::PrivateKey::from_seed(seed);
                let handshake = Sake::new(
                    ed25519.public_key(),
                    Duration::from_secs(5),
                    Duration::from_secs(10),
                )
                .with(ed25519, X25519)
                .with(ml_dsa, X25519);
                Cups::new(handshake)
            };
            let suite =
                |key: &MlDsa| SakeCupsSuite::named(key.public_key(), X25519, 1, cups::Version::V1);

            // Sets 5 and 6 register the local node under its old and new key, which share scheme
            // byte 1. The local node holds one of them.
            let (old_key, new_key) = (MlDsa::from_seed(1), MlDsa::from_seed(2));
            let (old, new) = (suite(&old_key), suite(&new_key));
            let local = ed25519::PrivateKey::from_seed(1).public_key();
            let held = if holds_new { new_key } else { old_key };
            let myself = Myself {
                name: local.clone(),
                ingress: test_socket().into(),
                timestamp: 0,
                namespace: NAMESPACE.to_vec(),
                keys: Arc::new(keys(1, held)),
            };
            let config = Config {
                allow_private_ips: true,
                allow_dns: true,
                max_sets: NZUsize!(2),
                dial_fail_limit: 1,
                peer_connection_cooldown: Duration::from_millis(100),
                handshake_interval: Duration::ZERO,
                block_duration: Duration::from_secs(100),
            };
            let mut directory = Directory::<_, ed25519::PublicKey, SakeCupsSuite>::init(
                context.child("directory"),
                Vec::new(),
                myself,
                KnownSuites::default(),
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );
            let peer_key = MlDsa::from_seed(3);
            let peer = ed25519::PrivateKey::from_seed(3).public_key();
            let peer_suite = suite(&peer_key);
            for (index, own) in [(5, &old), (6, &new)] {
                let set = [
                    (local.clone(), own.clone()),
                    (peer.clone(), peer_suite.clone()),
                ];
                directory
                    .track(index, Map::try_from(set).unwrap().into())
                    .unwrap();
            }

            // The peer tracks both sets.
            let verifier = types::InfoVerifier::new(
                keys(3, peer_key),
                4,
                Duration::from_secs(30),
                NAMESPACE.to_vec(),
            );
            for (index, own) in [(5, old), (6, new)] {
                let set = HashMap::from([(local.clone(), own), (peer.clone(), peer_suite.clone())]);
                verifier.known().write().insert(index, Arc::new(set));
            }

            // Each set shares the local record only under the held key, and it verifies.
            for index in [5, 6] {
                let shared = (index == 6) == holds_new;
                let named: Vec<_> = directory
                    .infos(&wanting(&directory, index, &local))
                    .unwrap()
                    .into_iter()
                    .map(|info| match info {
                        Signed::Named(info) => info,
                        Signed::Keyed(_) => panic!("expected a named record"),
                    })
                    .collect();
                let verified = verifier
                    .validate_named_peers(
                        &context,
                        types::NamedPeers {
                            index,
                            named: named.clone(),
                        },
                    )
                    .unwrap();
                assert_eq!(named.len(), usize::from(shared));
                assert_eq!(verified.len(), usize::from(shared));
            }
        });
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
            let _reservation = directory
                .accept(&peer, inbound(2))
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 0, false), ConnectResult::Session);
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
            let _reservation = directory
                .accept(&peer, inbound(2))
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 0, false), ConnectResult::Session);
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
            let _reservation = directory
                .accept(&peer, inbound(0))
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 0, false), ConnectResult::Session);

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
    /// makes the peer known. The peer stays dialable throughout.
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
            assert_eq!(directory.dialable().peers, vec![peer.clone()]);

            // A record under suite 3 answers both sets.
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
            let _reservation = directory
                .accept(&peer, inbound(2))
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 0, false), ConnectResult::Session);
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
                handshake_interval: Duration::ZERO,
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
                |_, _| true,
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

    /// Keys whose every suite is named with the one scheme byte 7, as when each suite gives a peer
    /// another key of one protocol.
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

    /// Checks that a peer may change its key within one protocol. Two tracked sets register it
    /// under two suites that share a scheme byte and differ in key. A record under each suite is
    /// held under that suite alone, each set knows the peer once it holds its own record, and
    /// each set shares its own.
    #[test]
    fn test_named_suites_sharing_a_scheme() {
        deterministic::Runner::default().start(|context| async move {
            let local = PrivateKey::from_seed(0).public_key();
            let peer_signer = PrivateKey::from_seed(1);
            let peer = peer_signer.public_key();
            let myself = Myself {
                name: local,
                ingress: test_socket().into(),
                timestamp: 0,
                namespace: NAMESPACE.to_vec(),
                keys: Arc::new(SharedScheme),
            };
            let mut directory = suited_directory(context.child("suited"), myself, 2);
            directory.track(5, suited_set(&[&peer], 5)).unwrap();
            directory.track(6, suited_set(&[&peer], 6)).unwrap();
            for index in [5, 6] {
                let suite = directory.known.read()[&index].get(&peer).copied();
                assert_eq!(suite, Some(u8::try_from(index).unwrap()));
            }
            context.sleep(Duration::from_secs(1)).await;

            // The peer signs a record under each key, the one under the new suite with a later
            // timestamp. Each is held under its own suite, and both sets know the peer.
            let address = SocketAddr::from(([8, 8, 8, 8], 1000));
            directory.update_peers(vec![
                (named_info(&peer_signer, address, 10, 7), 5),
                (named_info(&peer_signer, address, 20, 7), 6),
            ]);
            assert!(knows(&directory, 5, &peer));
            assert!(knows(&directory, 6, &peer));

            // Once connected, each set shares its own record.
            let _reservation = directory
                .accept(&peer, inbound(6))
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 0, false), ConnectResult::Session);
            assert_eq!(shared(&mut directory, 5, &peer), [10]);
            assert_eq!(shared(&mut directory, 6, &peer), [20]);
            let ingress = directory.peers.get(&peer).unwrap().ingress().cloned();
            assert_eq!(ingress, Some(Ingress::Socket(address)));
        });
    }

    /// Checks that a peer that restarts at a new address is dialed there as soon as a newer record
    /// arrives under any suite. A set that holds a record under its own suite keeps knowing the
    /// peer and shares that record, even if it is older than the one the peer is dialed at.
    #[test]
    fn test_newer_record_moves_the_dial_address_under_any_suite() {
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

            // The peer restarts at a new address and greets under suite 2. It is dialed there at
            // once, and both sets still know it.
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, new, 20)), 2)]);
            let ingress = directory.peers.get(&peer).unwrap().ingress().cloned();
            assert_eq!(ingress, Some(Ingress::Socket(new)));
            assert!(knows(&directory, 1, &peer));
            assert!(knows(&directory, 2, &peer));

            // Once connected, each set shares the record held under its own suite.
            context.sleep(Duration::from_secs(1)).await;
            let _reservation = directory
                .accept(&peer, inbound(2))
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 0, false), ConnectResult::Session);
            assert_eq!(shared(&mut directory, 1, &peer), [10]);
            assert_eq!(shared(&mut directory, 2, &peer), [20]);
        });
    }

    /// Checks that a bootstrapper keeps the suite of the last set that names it once that set is
    /// evicted, with its connection and the record learned under that suite. This holds whether
    /// the set names it as a primary or a secondary peer, and under a legacy keyed or a named
    /// suite.
    #[rstest]
    #[case::primary_keyed(false, 6)]
    #[case::secondary_keyed(true, 6)]
    #[case::primary_named(false, 7)]
    #[case::secondary_named(true, 7)]
    fn test_bootstrapper_keeps_suite_and_record_on_eviction(
        #[case] secondary: bool,
        #[case] suite: u8,
    ) {
        deterministic::Runner::default().start(|context| async move {
            // Even suites are keyed and odd suites are named.
            let signer = PrivateKey::from_seed(0);
            let local = signer.public_key();
            let boot_signer = PrivateKey::from_seed(1);
            let boot = boot_signer.public_key();
            let other = PrivateKey::from_seed(2).public_key();
            let configured = SocketAddr::from(([8, 8, 8, 8], 1000));
            let learned = SocketAddr::from(([8, 8, 4, 4], 2000));
            let config = Config {
                allow_private_ips: true,
                allow_dns: true,
                max_sets: NZUsize!(1),
                dial_fail_limit: 1,
                peer_connection_cooldown: Duration::from_millis(100),
                handshake_interval: Duration::ZERO,
                block_duration: Duration::from_secs(100),
            };
            let myself = Myself {
                keys: Arc::new(types::Parity(types::Keyed(signer.clone()))),
                ..Myself::keyed(signer, NAMESPACE, test_socket(), 0)
            };
            let known = KnownSuites::default();
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::<_, PublicKey, u8>::init(
                context.child("directory"),
                vec![(boot.clone(), configured.into(), 2)],
                myself,
                known.clone(),
                config,
                releaser,
                |_, _| true,
            );

            // No tracked set names it, so it is reached under its configured suite.
            assert_eq!(directory.acceptable(&boot).peer(), [2]);
            assert_eq!(directory.dialable().peers, vec![boot.clone()]);

            // A set names it under `suite`. Connect and learn its address under that suite.
            let boot_map = Map::try_from([(boot.clone(), suite)]).unwrap();
            let me = Map::try_from([(local.clone(), suite)]).unwrap();
            let set = if secondary {
                TrackedPeers::new(me, boot_map)
            } else {
                TrackedPeers::new(boot_map, me)
            };
            directory.track(0, set).unwrap();
            assert_eq!(directory.acceptable(&boot).peer(), [suite]);
            assert_eq!(known.read()[&0].get(&boot), Some(&suite));
            let (reservation, dialed) = directory.dial(&boot).expect("bootstrapper must reserve");
            assert_eq!(dialed.peer, suite);
            assert_eq!(directory.connect(&boot, 0, true), ConnectResult::Session);
            let greeting = if suite.is_multiple_of(2) {
                Signed::Keyed(create_info(&boot_signer, learned, 10))
            } else {
                named_info(&boot_signer, learned, 10, suite)
            };
            directory.update_peers(vec![(greeting, suite)]);
            let ingress = |directory: &Directory<_, _, u8>| {
                directory.peers.get(&boot).unwrap().ingress().cloned()
            };
            assert_eq!(ingress(&directory), Some(Ingress::Socket(learned)));

            // A set that does not name it evicts that set. The suite, the connection, and the
            // record all stay.
            let killed = directory
                .track(1, suited_set(&[&local, &other], suite))
                .unwrap();
            assert!(killed.is_empty());
            assert!(!directory.teardown(&boot).any());
            assert_eq!(ingress(&directory), Some(Ingress::Socket(learned)));

            // No tracked set names it, so gossip carries no record of it to verify.
            assert!(known.read().values().all(|set| !set.contains_key(&boot)));

            // Once the connection closes, it is dialed again at the learned address under the
            // same suite.
            directory.release(reservation.metadata().clone(), reservation.id());
            context.sleep(Duration::from_secs(1)).await;
            assert_eq!(directory.acceptable(&boot).peer(), [suite]);
            let (reservation, dialed) = directory.dial(&boot).expect("bootstrapper must reserve");
            assert_eq!(dialed.peer, suite);
            let Metadata::Dialer(_, ingress) = reservation.metadata() else {
                panic!("dial must reserve as the dialer");
            };
            assert_eq!(ingress, &Ingress::Socket(learned));
        });
    }

    /// Dials `peer`, releases the reservation, and returns the address and suite of the dial.
    fn dialed(
        directory: &mut Directory<deterministic::Context, PublicKey, u8>,
        peer: &PublicKey,
    ) -> (Ingress, u8) {
        let (reservation, suite) = directory.dial(peer).expect("peer must reserve");
        let Metadata::Dialer(_, ingress) = reservation.metadata() else {
            panic!("dial must reserve as the dialer");
        };
        let ingress = ingress.clone();
        directory.release(reservation.metadata().clone(), reservation.id());
        (ingress, suite.peer)
    }

    /// Checks that a peer is dialed at the record with the highest timestamp held for it, under
    /// the suite of its latest set, whichever accepted suite that record was verified under. The peer
    /// moves from X to Y and its record at Y arrives under the older suite.
    #[test]
    fn test_dial_address_is_the_newest_record() {
        deterministic::Runner::default().start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let peer_signer = PrivateKey::from_seed(1);
            let peer = peer_signer.public_key();
            let myself = Myself::keyed(signer, NAMESPACE, test_socket(), 0);
            let mut directory = suited_directory(context.child("suited"), myself, 2);
            directory.track(0, suited_set(&[&peer], 1)).unwrap();
            directory.track(1, suited_set(&[&peer], 2)).unwrap();

            // The record at X is held under the latest suite.
            let x = SocketAddr::from(([8, 8, 8, 8], 1000));
            let y = SocketAddr::from(([8, 8, 4, 4], 2000));
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, x, 100)), 2)]);
            assert_eq!(dialed(&mut directory, &peer), (Ingress::Socket(x), 2));

            // A newer record at Y under the older suite moves the dial address.
            context.sleep(Duration::from_millis(200)).await;
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, y, 200)), 1)]);
            assert_eq!(dialed(&mut directory, &peer), (Ingress::Socket(y), 2));
        });
    }

    /// Checks that an older record under the latest suite, such as a replayed one, does not move
    /// the dial address while a newer record is held under another accepted suite. Of two
    /// records with the same timestamp the one under the suite of the newest set is dialed.
    #[test]
    fn test_older_record_does_not_move_the_dial_address() {
        deterministic::Runner::default().start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let peer_signer = PrivateKey::from_seed(1);
            let peer = peer_signer.public_key();
            let myself = Myself::keyed(signer, NAMESPACE, test_socket(), 0);
            let mut directory = suited_directory(context.child("suited"), myself, 2);
            directory.track(0, suited_set(&[&peer], 1)).unwrap();
            directory.track(1, suited_set(&[&peer], 2)).unwrap();

            // The record at Y is held under the older suite.
            let x = SocketAddr::from(([8, 8, 8, 8], 1000));
            let y = SocketAddr::from(([8, 8, 4, 4], 2000));
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, y, 30)), 1)]);

            // An older record at X under the latest suite is held for that suite and leaves the
            // dial address.
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, x, 20)), 2)]);
            assert_eq!(dialed(&mut directory, &peer), (Ingress::Socket(y), 2));

            // One with the same timestamp as the record at Y is dialed, as the newest set
            // registers its suite.
            context.sleep(Duration::from_millis(200)).await;
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, x, 30)), 2)]);
            assert_eq!(dialed(&mut directory, &peer), (Ingress::Socket(x), 2));
        });
    }

    /// Checks that a peer whose only record was verified under a suite that retires stays
    /// dialable at the same address under the new suite. The record is no longer shared, and the
    /// set of the new suite asks for a record under it.
    #[test]
    fn test_retired_suite_keeps_the_dial_address() {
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
            directory.track(0, suited_set(&[&local, &peer], 1)).unwrap();
            let x = SocketAddr::from(([8, 8, 8, 8], 1000));
            directory.update_peers(vec![(named_info(&peer_signer, x, 10, 1), 1)]);

            // Records are shared only once their timestamp has passed.
            context.sleep(Duration::from_secs(1)).await;

            // Two sets that register suite 3 retire suite 1.
            directory.track(1, suited_set(&[&local, &peer], 3)).unwrap();
            directory.track(2, suited_set(&[&local, &peer], 3)).unwrap();

            // Each set asks for the peer, which is dialed at the same address under suite 3.
            assert!(!knows(&directory, 1, &peer));
            assert!(!knows(&directory, 2, &peer));
            assert_eq!(directory.dialable().peers, vec![peer.clone()]);
            assert_eq!(dialed(&mut directory, &peer), (Ingress::Socket(x), 3));

            // Once connected, no set shares the record.
            context.sleep(Duration::from_millis(200)).await;
            let _reservation = directory
                .accept(&peer, inbound(3))
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 0, false), ConnectResult::Session);
            assert!(shared(&mut directory, 1, &peer).is_empty());
            assert!(shared(&mut directory, 2, &peer).is_empty());
        });
    }

    /// Keys of a node whose suites 1, 2 and 11 carry scheme bytes 1, 2 and 1. Each suite names
    /// its own key, that of the seed equal to the suite, so suites 1 and 11 are two keys of one
    /// protocol. The node holds those keys and no key for other suites. Counts the signatures
    /// it makes.
    struct Seeded(Arc<std::sync::atomic::AtomicUsize>);

    impl Records<PublicKey, u8> for Seeded {
        fn max_signature_size(&self) -> usize {
            <Signature as FixedSize>::SIZE
        }

        fn sign(&self, suite: &u8, namespace: &[u8], message: &[u8]) -> Option<IoBuf> {
            self.scheme(suite)?;
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let signature = PrivateKey::from_seed(u64::from(*suite)).sign(namespace, message);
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
            if self.scheme(suite).is_none() {
                return false;
            }
            let key = PrivateKey::from_seed(u64::from(*suite)).public_key();
            Signature::decode(Copying(signature))
                .is_ok_and(|signature| key.verify(namespace, message, &signature))
        }

        fn scheme(&self, suite: &u8) -> Option<u8> {
            matches!(suite, 1 | 2 | 11).then_some(suite % 10)
        }

        fn keyed_signature_size(&self) -> Option<usize> {
            None
        }

        fn verify_keyed(&self, _: &PublicKey, _: &[u8], _: &[u8], _: &[u8]) -> bool {
            false
        }
    }

    /// Checks that the local record is signed once per own suite, on first use, with the key
    /// that suite names, and that greetings and the local record shared for each set come from
    /// that one signature. Two own suites that share a scheme byte and differ in key take a
    /// signature each, and a signature outlives the sets that registered its suite.
    #[test]
    fn test_local_record_is_signed_once_per_own_suite() {
        deterministic::Runner::default().start(|context| async move {
            let local = PrivateKey::from_seed(0).public_key();
            let peer = PrivateKey::from_seed(9).public_key();
            let signs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let keys = Arc::new(Seeded(signs.clone()));
            let signed = || signs.load(std::sync::atomic::Ordering::Relaxed);
            let myself = Myself {
                name: local.clone(),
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
                if Some(info.scheme) != keys.scheme(&suite) {
                    return false;
                }
                let msg = types::NamedInfo::payload(
                    &info.name,
                    &info.ingress,
                    info.timestamp,
                    info.scheme,
                );
                keys.verify(
                    &info.name,
                    &suite,
                    &types::named_namespace(NAMESPACE),
                    msg.as_ref(),
                    info.signature.as_ref(),
                )
            };
            let record = |directory: &mut Directory<_, _, u8>, index| {
                let bit_vec = wanting(directory, index, &local);
                let mut infos = directory.infos(&bit_vec).unwrap();
                assert!(infos.len() <= 1);
                infos.pop()
            };

            // Greetings on any number of connections under suite 1 take one signature, and the
            // local record shared for set 1 is that one.
            for _ in 0..3 {
                let greeting = directory.greeting(&1).unwrap();
                assert!(verify_named(&greeting, 1));
            }
            assert_eq!(signed(), 1);
            assert!(verify_named(&record(&mut directory, 1).unwrap(), 1));
            assert_eq!(signed(), 1);

            // Suite 11 shares the scheme byte of suite 1 and names another key. It takes its own
            // signature, which verifies under its key alone.
            for _ in 0..3 {
                let greeting = directory.greeting(&11).unwrap();
                assert!(verify_named(&greeting, 11));
                assert!(!verify_named(&greeting, 1));
            }
            assert_eq!(signed(), 2);

            // Another scheme byte takes one more signature, whether gossip or a greeting uses it
            // first. A suite whose key the node does not hold signs nothing.
            assert!(verify_named(&record(&mut directory, 2).unwrap(), 2));
            assert!(!verify_named(&record(&mut directory, 2).unwrap(), 1));
            assert!(verify_named(&directory.greeting(&2).unwrap(), 2));
            assert!(directory.greeting(&3).is_none());
            assert_eq!(signed(), 3);

            // The signature outlives the sets that registered its suite.
            directory.track(3, suited_set(&[&local, &peer], 2)).unwrap();
            directory.track(4, suited_set(&[&local, &peer], 2)).unwrap();
            assert!(verify_named(&directory.greeting(&1).unwrap(), 1));
            assert_eq!(signed(), 3);
        });
    }

    /// Checks that the shared map holds exactly the tracked sets, keyed by index, each with the
    /// suite it registers for every name. A set is present once tracked and absent once evicted.
    /// A set that names only the local node is present, a set of a legacy suite is present, and
    /// a set holds its secondary names. A bootstrapper no set names is in no set.
    #[test]
    fn test_known_suites_follow_the_tracked_sets() {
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
            let (peer, other) = (
                PrivateKey::from_seed(2).public_key(),
                PrivateKey::from_seed(3).public_key(),
            );
            let myself = Myself {
                name: local.public_key(),
                ingress: test_socket().into(),
                timestamp: 0,
                namespace: NAMESPACE.to_vec(),
                keys: Arc::new(NamedSuite),
            };
            let known = KnownSuites::default();
            let mut directory = Directory::init(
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
                    handshake_interval: Duration::ZERO,
                },
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            let snapshot = || -> HashMap<u64, HashMap<PublicKey, u8>> {
                known
                    .read()
                    .iter()
                    .map(|(index, set)| (*index, (**set).clone()))
                    .collect()
            };
            let expected = |sets: &[(u64, &[(&PublicKey, u8)])]| -> HashMap<_, _> {
                sets.iter()
                    .map(|(index, set)| {
                        let set = set.iter().map(|(peer, suite)| ((*peer).clone(), *suite));
                        (*index, set.collect())
                    })
                    .collect()
            };

            // Before any set is tracked, the map is empty.
            assert!(snapshot().is_empty());

            // Set 3 names the bootstrapper under named suite 2.
            directory.track(3, suited_set(&[&bootstrapper], 2)).unwrap();
            assert_eq!(snapshot(), expected(&[(3, &[(&bootstrapper, 2)])]));

            // Set 4 names only the local node.
            let local = local.public_key();
            directory.track(4, suited_set(&[&local], 2)).unwrap();
            assert_eq!(
                snapshot(),
                expected(&[(3, &[(&bootstrapper, 2)]), (4, &[(&local, 2)])])
            );

            // Set 5 names a primary and a secondary under legacy suite 0 and evicts set 3.
            let primary = Map::try_from([(peer.clone(), 0)]).unwrap();
            let secondary = Map::try_from([(other.clone(), 0)]).unwrap();
            directory
                .track(5, TrackedPeers::new(primary, secondary))
                .unwrap();
            assert_eq!(
                snapshot(),
                expected(&[(4, &[(&local, 2)]), (5, &[(&peer, 0), (&other, 0)])])
            );
        });
    }

    /// Returns a directory with `u8` suites for the local node of seed 0, in which every two
    /// suites pair, tracking up to `max_sets` sets, and the name of the peer of seed 1.
    fn paired_directory(
        context: &deterministic::Context,
        max_sets: usize,
    ) -> (
        Directory<deterministic::Context, PublicKey, u8>,
        PublicKey,
        PublicKey,
    ) {
        let signer = PrivateKey::from_seed(0);
        let local = signer.public_key();
        let myself = Myself::keyed(signer, NAMESPACE, test_socket(), 100);
        let directory = suited_directory(context.child("paired"), myself, max_sets);
        (directory, local, PrivateKey::from_seed(1).public_key())
    }

    /// Returns a peer set that registers the local node under `own` and the peer under `peer`.
    fn pair_set(
        local: &PublicKey,
        own: u8,
        peer: &PublicKey,
        suite: u8,
    ) -> TrackedPeers<Map<PublicKey, u8>> {
        Map::try_from([(local.clone(), own), (peer.clone(), suite)])
            .unwrap()
            .into()
    }

    /// Checks what the bouncer answers for a peer: every suite a tracked set registers for it,
    /// with any own key, while it has no connection. While connected, nothing during the
    /// cooldown and exactly the candidates ahead of the connection's pair, each with its own
    /// suite, after it. Here sets 0 and 1 register both ends under suites 0 and 1, as when a
    /// newer set registers SAKE V1 for the keys a SAKE V0 connection runs under, and only the V1
    /// pair is admitted while that connection is up.
    #[test]
    fn test_bouncer_answers_the_pairs_ahead_of_the_connection() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 2);
            directory.track(0, pair_set(&local, 0, &peer, 0)).unwrap();
            directory.track(1, pair_set(&local, 1, &peer, 1)).unwrap();
            assert_eq!(directory.acceptable(&peer).pairs, [(1, None), (0, None)]);

            // Connect under (0, 0). Nothing is admitted during the cooldown.
            let _reservation = directory
                .accept(&peer, inbound(0))
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 0, false), ConnectResult::Session);
            assert!(directory.acceptable(&peer).pairs.is_empty());

            // After the cooldown, only (1, 1) is admitted.
            context.sleep(Duration::from_millis(100)).await;
            assert_eq!(directory.acceptable(&peer).pairs, [(1, Some(1))]);
        });
    }

    /// Checks that a handshake with a peer that has no connection is refused after it completes
    /// while the peer's cooldown runs, as without suites, although the bouncer admitted it.
    #[test]
    fn test_cooldown_refuses_a_new_connection_after_the_handshake() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 2);
            directory.track(0, pair_set(&local, 1, &peer, 1)).unwrap();
            let reservation = directory
                .accept(&peer, inbound(1))
                .expect("peer must reserve");
            assert!(directory.release(reservation.metadata().clone(), reservation.id()));
            assert_eq!(directory.acceptable(&peer).pairs, [(1, None)]);
            assert!(directory.accept(&peer, inbound(1)).is_none());
            let metrics = context.encode();
            assert_eq!(
                metric_value(&metrics, "paired_directory_limits_total", &peer.to_string()),
                Some(1)
            );
        });
    }

    /// Checks that evicting the set that registered only the own suite of a connection closes
    /// nothing: the peer's suite is still registered.
    #[test]
    fn test_evicting_the_own_suite_of_a_connection_closes_nothing() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 2);
            directory.track(0, pair_set(&local, 1, &peer, 5)).unwrap();
            let _reservation = directory
                .accept(
                    &peer,
                    Pair {
                        own: Some(1),
                        peer: 5,
                    },
                )
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 1, false), ConnectResult::Session);

            // Sets 1 and 2 give the local node suite 2 and keep the peer's. Set 0 is evicted.
            for index in [1, 2] {
                let killed = directory
                    .track(index, pair_set(&local, 2, &peer, 5))
                    .unwrap();
                assert!(killed.is_empty(), "no connection may close");
            }
            assert!(!directory.teardown(&peer).any());
            assert_eq!(directory.peers[&peer].status(), Status::Active);
        });
    }

    /// Checks that a claim changes nothing: the decision for a claim of a peer whose dial is
    /// reserved is taken through a shared reference, and the dial that then fails moves the next
    /// dial to the older pair, as when a third party claims the peer's name during each dial.
    #[test]
    fn test_claim_during_a_dial_does_not_keep_its_pair() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 2);
            let peer_signer = PrivateKey::from_seed(1);
            directory.track(0, pair_set(&local, 0, &peer, 0)).unwrap();
            directory.track(1, pair_set(&local, 1, &peer, 1)).unwrap();
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 200)),
                1,
            )]);

            // The first dial is under (1, 1). A claim of the peer arrives while it is reserved.
            let (first, pair) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(pair, inbound(1));
            let view: &Directory<_, _, u8> = &directory;
            assert!(view.acceptable(&peer).pairs.is_empty());

            // The dial fails, and the next one is under (0, 0).
            assert!(directory.release(first.metadata().clone(), first.id()));
            context.sleep(Duration::from_millis(100)).await;
            let (_second, pair) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(pair, inbound(0));
        });
    }

    /// Checks that a registration that changes the dial order returns the next dial to the
    /// preferred pair, also when a second registration before that dial changes the order back.
    ///
    /// ```text
    ///   sets 0, 1     candidates (1, 1) (0, 0)     the dial of (1, 1) fails
    ///   set 2         candidates (0, 0) (1, 1)
    ///   set 3         candidates (1, 1) (0, 0)     the next dial is (1, 1)
    /// ```
    #[test]
    fn test_dial_order_restarts_although_a_second_registration_restores_it() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 4);
            let peer_signer = PrivateKey::from_seed(1);
            directory.track(0, pair_set(&local, 0, &peer, 0)).unwrap();
            directory.track(1, pair_set(&local, 1, &peer, 1)).unwrap();
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 200)),
                1,
            )]);

            // The dial of the preferred pair fails, so the older pair is next.
            let (failed, pair) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(pair, inbound(1));
            assert!(directory.release(failed.metadata().clone(), failed.id()));

            // Two sets arrive during the cooldown. The first prefers the older pair and the
            // second the newer one again.
            directory.track(2, pair_set(&local, 0, &peer, 0)).unwrap();
            directory.track(3, pair_set(&local, 1, &peer, 1)).unwrap();
            context.sleep(Duration::from_millis(100)).await;
            let (_reservation, pair) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(pair, inbound(1));
        });
    }

    /// Checks that a peer with several pairs to dial may be dialed again once the handshake
    /// interval has passed, and a peer with one pair once its cooldown has. The cooldown is
    /// 100ms with a jitter of up to 100ms, and the handshake interval is 1000ms.
    ///
    /// ```text
    ///   tracked sets     pairs to dial     next dial after a failed dial
    ///   0                (0, 0)            100ms to 200ms
    ///   0, 1             (1, 1) (0, 0)     1000ms to 1100ms
    /// ```
    #[rstest]
    #[case::one_pair(1, 100)]
    #[case::two_pairs(2, 1000)]
    fn test_peer_with_several_pairs_is_dialed_at_the_handshake_interval(
        #[case] sets: u8,
        #[case] earliest: u64,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 2);
            directory.handshake_interval = Duration::from_millis(1000);
            let peer_signer = PrivateKey::from_seed(1);
            for set in 0..sets {
                directory
                    .track(u64::from(set), pair_set(&local, set, &peer, set))
                    .unwrap();
            }
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 200)),
                sets - 1,
            )]);

            // A dial of the peer fails.
            let start = context.current();
            let (failed, _) = directory.dial(&peer).expect("peer must reserve");
            assert!(directory.release(failed.metadata().clone(), failed.id()));

            // The peer may be dialed again within the jitter after the earliest time.
            let dialable = directory.dialable();
            assert!(dialable.peers.is_empty());
            let earliest = Duration::from_millis(earliest);
            let wait = dialable
                .next_query_at
                .expect("peer must become dialable")
                .duration_since(start)
                .unwrap();
            assert!(
                (earliest..=earliest + Duration::from_millis(100)).contains(&wait),
                "{wait:?}"
            );
            context.sleep(wait).await;
            assert_eq!(directory.dialable().peers, vec![peer]);
        });
    }

    /// Checks that the wait of a peer with several pairs runs from the end of its last failed
    /// dial, and that a peer with one pair waits for its cooldown alone. The cooldown is 100ms
    /// with a jitter of up to 100ms, the handshake interval is 1000ms, and the dial fails 400ms
    /// after it was reserved.
    ///
    /// ```text
    ///   tracked sets     pairs to dial     next dial after the dial was reserved
    ///   0                (0, 0)            100ms to 200ms: at once when the dial fails
    ///   0, 1             (1, 1) (0, 0)     1400ms to 1500ms
    /// ```
    #[rstest]
    #[case::one_pair(1)]
    #[case::two_pairs(2)]
    fn test_peer_with_several_pairs_waits_from_the_end_of_its_failed_dial(#[case] sets: u8) {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 2);
            directory.handshake_interval = Duration::from_millis(1000);
            let peer_signer = PrivateKey::from_seed(1);
            for set in 0..sets {
                directory
                    .track(u64::from(set), pair_set(&local, set, &peer, set))
                    .unwrap();
            }
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 200)),
                sets - 1,
            )]);

            // A dial of the peer fails after 400ms.
            let start = context.current();
            let (failed, _) = directory.dial(&peer).expect("peer must reserve");
            context.sleep(Duration::from_millis(400)).await;
            assert!(directory.release(failed.metadata().clone(), failed.id()));

            // A peer with one pair may be dialed at once.
            let dialable = directory.dialable();
            if sets == 1 {
                assert_eq!(dialable.peers, vec![peer]);
                return;
            }

            // A peer with two pairs waits for the handshake interval and the jitter from now.
            assert!(dialable.peers.is_empty());
            let next = dialable.next_query_at.expect("peer must become dialable");
            let wait = next.duration_since(start).unwrap();
            assert!(
                (Duration::from_millis(1400)..=Duration::from_millis(1500)).contains(&wait),
                "{wait:?}"
            );
            context.sleep_until(next).await;
            assert_eq!(directory.dialable().peers, vec![peer]);
        });
    }

    /// Checks that a dial that connected does not hold back the next dial of a peer with
    /// several pairs. Its connection closes 400ms after it was reserved, which is past the
    /// cooldown and its jitter, and the peer may be dialed at once.
    #[test]
    fn test_dial_that_connected_does_not_hold_back_the_next_dial() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 2);
            directory.handshake_interval = Duration::from_millis(1000);
            let peer_signer = PrivateKey::from_seed(1);
            directory.track(0, pair_set(&local, 0, &peer, 0)).unwrap();
            directory.track(1, pair_set(&local, 1, &peer, 1)).unwrap();
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 200)),
                1,
            )]);

            // The dial of the newer pair connects, and the connection closes after 400ms.
            let (failed, _) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 1, true), ConnectResult::Session);
            context.sleep(Duration::from_millis(400)).await;
            assert!(directory.release(failed.metadata().clone(), failed.id()));
            assert_eq!(directory.dialable().peers, vec![peer]);
        });
    }

    /// Checks that a dial made from a listing that is no longer current waits for the
    /// handshake interval too, reserves nothing and leaves the next pair in place. The
    /// cooldown is 100ms and the handshake interval is 1000ms. The peer has a link under
    /// (0, 0) when the dial of (1, 1) fails:
    ///
    /// ```text
    ///   0 ms       the dial of (1, 1) fails          one pair is ahead of the link
    ///   250 ms     the peer is listed                its cooldown has passed
    ///   300 ms     the link closes                   two pairs to dial, (0, 0) is next
    ///   500 ms     a dial from that listing waits    (0, 0) is still next
    ///   1200 ms    the dial of (0, 0) is made
    /// ```
    #[test]
    fn test_dial_from_an_old_listing_waits_for_the_handshake_interval() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 2);
            directory.handshake_interval = Duration::from_millis(1000);
            let peer_signer = PrivateKey::from_seed(1);
            directory.track(0, pair_set(&local, 0, &peer, 0)).unwrap();
            directory.track(1, pair_set(&local, 1, &peer, 1)).unwrap();
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 200)),
                1,
            )]);

            // The peer links under the older pair, and the dial of the newer pair fails.
            let link = directory
                .accept(&peer, inbound(0))
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 0, false), ConnectResult::Session);
            context.sleep(Duration::from_millis(100)).await;
            let (failed, _) = directory.dial(&peer).expect("peer must reserve");
            assert!(!directory.release(failed.metadata().clone(), failed.id()));

            // The peer is listed once its cooldown has passed. One pair is ahead of the link.
            context.sleep(Duration::from_millis(250)).await;
            assert_eq!(directory.dialable().peers, vec![peer.clone()]);

            // The link closes. A dial from that listing waits.
            context.sleep(Duration::from_millis(50)).await;
            assert!(directory.release(link.metadata().clone(), link.id()));
            context.sleep(Duration::from_millis(200)).await;
            assert!(
                directory.dial(&peer).is_none(),
                "the dial must wait for the handshake interval"
            );
            assert!(directory.dialable().peers.is_empty());

            // The dial is made after the interval and its jitter, under the older pair.
            context.sleep(Duration::from_millis(700)).await;
            let (_dial, pair) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(pair, inbound(0));
        });
    }

    /// Checks that a peer with several pairs that was never dialed is listed and dialed at
    /// once, at the first instant of the clock. The handshake interval is 1000ms.
    #[test]
    fn test_peer_never_dialed_is_dialed_at_once() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 2);
            directory.handshake_interval = Duration::from_millis(1000);
            let peer_signer = PrivateKey::from_seed(1);
            directory.track(0, pair_set(&local, 0, &peer, 0)).unwrap();
            directory.track(1, pair_set(&local, 1, &peer, 1)).unwrap();
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 200)),
                1,
            )]);
            assert_eq!(directory.dialable().peers, vec![peer.clone()]);
            assert!(directory.dial(&peer).is_some());
        });
    }

    /// Checks that a set that names a peer again asks for no connection to close. The peer
    /// leaves every tracked set while a reservation for it is held, which queues it once. A
    /// later set names it again before the reservation is released and queues nothing.
    #[test]
    fn test_track_queues_no_peer_it_names_again() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 1);
            directory.track(0, pair_set(&local, 1, &peer, 1)).unwrap();
            let _reservation = directory
                .accept(&peer, inbound(1))
                .expect("peer must reserve");

            // Set 1 does not name the peer and evicts set 0.
            let killed = directory.track(1, suited_set(&[&local], 1)).unwrap();
            assert!(killed.iter().eq([&peer]));

            // Set 2 names the peer again while the reservation is held.
            let killed = directory.track(2, pair_set(&local, 1, &peer, 1)).unwrap();
            assert!(killed.is_empty(), "{killed:?}");
            assert!(!directory.teardown(&peer).any());
        });
    }

    /// Checks that a registration that leaves the pairs a peer is dialed under as they were
    /// keeps the place of the next dial. Set 0 alone names the node under protocol 1. A set
    /// that names neither end evicts it. The node still dials the newest suite of the peer with
    /// the key set 0 gave it, so the pair of set 1 stays next.
    ///
    /// ```text
    ///   tracked sets     dialed pairs          next dial
    ///   0, 1, 2          (11, 12) (21, 22)     (21, 22), the dial of (11, 12) failed
    ///   1, 2, 3          (11, 12) (21, 22)     (21, 22)
    /// ```
    #[test]
    fn test_dial_position_stays_while_the_dialed_pairs_stay() {
        deterministic::Runner::default().start(|context| async move {
            // Suites pair when they have the same tens digit, which stands for the protocol.
            let signer = PrivateKey::from_seed(0);
            let local = signer.public_key();
            let peer_signer = PrivateKey::from_seed(1);
            let peer = peer_signer.public_key();
            let config = Config {
                allow_private_ips: true,
                allow_dns: true,
                max_sets: NonZeroUsize::new(3).unwrap(),
                dial_fail_limit: 1,
                peer_connection_cooldown: Duration::from_millis(100),
                handshake_interval: Duration::ZERO,
                block_duration: Duration::from_secs(100),
            };
            let mut directory: Directory<_, _, u8> = Directory::init(
                context.child("directory"),
                vec![],
                Myself::keyed(signer, NAMESPACE, test_socket(), 100),
                KnownSuites::default(),
                config,
                new_releaser(context.child("releaser")),
                |own, peer| own / 10 == peer / 10,
            );
            directory.track(0, suited_set(&[&local], 11)).unwrap();
            directory.track(1, pair_set(&local, 21, &peer, 22)).unwrap();
            directory.track(2, suited_set(&[&peer], 12)).unwrap();
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 200)),
                22,
            )]);

            // The dial of the preferred pair fails, so the pair of set 1 is next.
            let (failed, pair) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(
                pair,
                Pair {
                    own: Some(11),
                    peer: 12
                }
            );
            assert!(directory.release(failed.metadata().clone(), failed.id()));

            // Set 3 names neither end and evicts set 0.
            let other = PrivateKey::from_seed(2).public_key();
            directory.track(3, suited_set(&[&other], 31)).unwrap();
            context.sleep(Duration::from_millis(100)).await;
            let (_reservation, pair) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(
                pair,
                Pair {
                    own: Some(21),
                    peer: 22
                }
            );
        });
    }

    /// Returns a directory that tracks two sets, the names of the peer P and of another peer,
    /// and the bit of P in the vector of each set this node knows. Each set names the local
    /// node, P and the other peer, set 0 under suite 1 and set 1 under suite 2. P is a primary
    /// of set 0 unless `secondary`.
    fn two_suites(
        context: &deterministic::Context,
        secondary: bool,
    ) -> (
        Directory<deterministic::Context, PublicKey, u8>,
        PublicKey,
        PublicKey,
    ) {
        let (mut directory, local, peer) = paired_directory(context, 2);
        let other = PrivateKey::from_seed(2).public_key();
        for (index, suite) in [(0, 1), (1, 2)] {
            let named = |names: &[&PublicKey]| {
                Map::from_iter_dedup(names.iter().map(|name| ((*name).clone(), suite)))
            };
            let set = if secondary && index == 0 {
                TrackedPeers::new(named(&[&local, &other]), named(&[&peer]))
            } else {
                TrackedPeers::new(named(&[&local, &peer, &other]), named(&[]))
            };
            directory.track(index, set).unwrap();
        }
        (directory, peer, other)
    }

    /// Returns the bit of `peer` in `bit_vec`, a vector of tracked set `index`.
    fn bit(
        directory: &Directory<deterministic::Context, PublicKey, u8>,
        bit_vec: &types::BitVec,
        peer: &PublicKey,
    ) -> bool {
        let primary = &directory.peer_sets[&bit_vec.index].primary;
        bit_vec.bits.get(primary.position(peer).unwrap() as u64)
    }

    /// A relay missed the middle move. The lagging node needs the return to X signed with
    /// the old key before it can accept X again.
    ///
    /// ```text
    ///   peer          X at 100  ->  Y at 200  ->  X at 300
    ///   relay         old key                     new key
    ///   lagging node                old key
    /// ```
    #[test]
    fn test_relay_refreshes_a_reused_address_for_a_lagging_node() {
        deterministic::Runner::default().start(|context| async move {
            // The peer returns to X with both keys of the same protocol.
            let (mut relay, _, peer) = paired_directory(&context, 2);
            let old = PrivateKey::from_seed(1);
            let x = test_socket();
            let y = SocketAddr::from(([8, 8, 8, 8], 9090));
            let myself = Myself {
                name: peer.clone(),
                ingress: x.into(),
                timestamp: 300,
                namespace: NAMESPACE.to_vec(),
                keys: Arc::new(Seeded(Arc::default())),
            };
            let mut owner = suited_directory(context.child("owner"), myself, 2);
            for (index, suite) in [(0, 1), (1, 11)] {
                relay.track(index, suited_set(&[&peer], suite)).unwrap();
                owner.track(index, suited_set(&[&peer], suite)).unwrap();
            }
            context.sleep(Duration::from_secs(1)).await;

            // The relay learns X at 300 from the greeting under the new key.
            relay.update_peers(vec![(named_info(&old, x, 100, 1), 1)]);
            let _link = relay.accept(&peer, inbound(11)).unwrap();
            assert_eq!(relay.connect(&peer, 11, false), ConnectResult::Session);
            relay.update_peers(vec![(owner.greeting(&11).unwrap(), 11)]);

            // The relay asks the owner even before the lagging node requests a record.
            assert!(knows(&relay, 0, &peer));
            let sent = relay.bit_vec(0, &peer);
            assert!(!bit(&relay, &sent, &peer));

            // The lagging node refuses the relay's first answer because it already knows Y.
            let mut lagging = Record::<_, u8>::unknown();
            lagging.register(0, 1);
            assert!(lagging.update(1, named_info(&old, y, 200, 1)));
            lagging.dial_failure(&y.into());
            assert!(lagging.want(&1, 1));
            let request = wanting(&relay, 0, &peer);
            let stale = relay.infos(&request).unwrap().pop().unwrap();
            assert_eq!(stale.timestamp(), 100);
            assert!(!lagging.update(1, stale));

            // The old key signs the same startup timestamp even when first used later.
            context.sleep(Duration::from_secs(1)).await;
            let fresh = owner.infos(&sent).unwrap().pop().unwrap();
            assert_eq!(fresh.timestamp(), 300);
            relay.update_peers(vec![(fresh, 1)]);
            assert!(bit(&relay, &relay.bit_vec(0, &peer), &peer));

            // The same request now returns X at 300 under the old key.
            let refreshed = relay.infos(&request).unwrap().pop().unwrap();
            assert_eq!(refreshed.timestamp(), 300);
            assert!(lagging.update(1, refreshed));
            assert!(!lagging.want(&1, 1));
            assert_eq!(lagging.ingress(), Some(&Ingress::Socket(x)));
        });
    }

    /// Only the owner is asked to refresh older records, whichever suite the link uses.
    /// Missing records are requested from everyone through the stored knowledge bits.
    #[rstest]
    #[case::moved(Some((1000, 100)), Some((2000, 200)), [false, true])]
    #[case::older_on_link(Some((1000, 300)), Some((2000, 200)), [true, false])]
    #[case::same_address(Some((2000, 100)), Some((2000, 200)), [false, true])]
    #[case::same_start(Some((2000, 200)), Some((2000, 200)), [true, true])]
    #[case::no_greeting(Some((1000, 100)), None, [true, false])]
    #[case::missing_record(None, Some((2000, 200)), [false, true])]
    fn test_bit_vec_asks_only_the_owner_for_older_records(
        #[case] first: Option<(u16, u64)>,
        #[case] second: Option<(u16, u64)>,
        #[case] expected: [bool; 2],
    ) {
        deterministic::Runner::default().start(|context| async move {
            // The peer connects under suite 2. Either suite may hold the newest record.
            let (mut directory, peer, other) = two_suites(&context, false);
            let peer_signer = PrivateKey::from_seed(1);
            let _link = directory.accept(&peer, inbound(2)).unwrap();
            assert_eq!(directory.connect(&peer, 2, false), ConnectResult::Session);
            for (suite, record) in [(1, first), (2, second)] {
                if let Some((port, timestamp)) = record {
                    let socket = SocketAddr::from(([8, 8, 8, 8], port));
                    directory.update_peers(vec![(
                        named_info(&peer_signer, socket, timestamp, suite),
                        suite,
                    )]);
                }
            }

            // Only the recipient's own bit can differ from the stored vector.
            for (index, known, expected) in [
                (0, first.is_some(), expected[0]),
                (1, second.is_some(), expected[1]),
            ] {
                let sent = directory.bit_vec(index, &peer);
                assert_eq!(bit(&directory, &sent, &peer), expected);
                assert_eq!(
                    bit(&directory, &sent, &other),
                    knows(&directory, index, &other)
                );
                assert_eq!(knows(&directory, index, &peer), known);
                assert_eq!(
                    directory.bit_vec(index, &other).bits,
                    directory.peer_sets[&index].primary.knowledge()
                );
            }
        });
    }

    /// Checks that a peer that is not a primary of a set has no bit in its vector, so the
    /// vector it receives is what this node knows, although its record under the suite of that
    /// set is older than the one held under another suite.
    #[test]
    fn test_bit_vec_to_a_peer_the_set_does_not_list_is_unchanged() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, peer, _) = two_suites(&context, true);
            let peer_signer = PrivateKey::from_seed(1);
            let _link = directory
                .accept(&peer, inbound(2))
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 2, false), ConnectResult::Session);
            for (suite, port, timestamp) in [(1, 1000, 100), (2, 2000, 200)] {
                let socket = SocketAddr::from(([8, 8, 8, 8], port));
                directory.update_peers(vec![(
                    Signed::Keyed(create_info(&peer_signer, socket, timestamp)),
                    suite,
                )]);
            }
            assert!(directory.peers[&peer].outdated(&1));
            assert_eq!(
                directory.bit_vec(0, &peer).bits,
                directory.peer_sets[&0].primary.knowledge()
            );
        });
    }

    /// Checks that a peer that leaves every tracked set and is named again while a dial of it
    /// is reserved keeps its record. An older record that arrives afterwards is refused, the
    /// peer is dialed at the same address, and the set that names it again knows it.
    #[test]
    fn test_peer_named_again_keeps_its_record() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 1);
            let peer_signer = PrivateKey::from_seed(1);
            let other = PrivateKey::from_seed(2).public_key();
            let x = SocketAddr::from(([8, 8, 8, 8], 1000));
            let y = SocketAddr::from(([8, 8, 4, 4], 2000));

            // The peer is dialed at Y, and the dial stays reserved.
            directory.track(0, pair_set(&local, 1, &peer, 1)).unwrap();
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, y, 200)), 1)]);
            let _reservation = directory.dial(&peer).expect("peer must reserve");

            // Set 1 does not name the peer and evicts set 0. Set 2 names it again.
            directory.track(1, pair_set(&local, 1, &other, 1)).unwrap();
            directory.track(2, pair_set(&local, 1, &peer, 1)).unwrap();

            // An older record at X is refused.
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, x, 100)), 1)]);
            assert_eq!(directory.peers[&peer].ingress(), Some(&Ingress::Socket(y)));
            assert!(knows(&directory, 2, &peer));
        });
    }

    /// Checks that a legacy record kept while no tracked set names its peer is held again when
    /// a set names the peer under another legacy suite. A legacy record verifies under the key
    /// the name encodes, whatever the legacy suite, so the set knows the peer and an older
    /// record is refused.
    #[test]
    fn test_peer_named_again_under_another_legacy_suite_keeps_its_record() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 1);
            let peer_signer = PrivateKey::from_seed(1);
            let other = PrivateKey::from_seed(2).public_key();
            let x = SocketAddr::from(([8, 8, 8, 8], 1000));
            let y = SocketAddr::from(([8, 8, 4, 4], 2000));

            // The peer is dialed at Y under legacy suite 1, and the dial stays reserved.
            directory.track(0, pair_set(&local, 1, &peer, 1)).unwrap();
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, y, 200)), 1)]);
            let _reservation = directory.dial(&peer).expect("peer must reserve");

            // Set 1 does not name the peer and evicts set 0. Set 2 names it under legacy
            // suite 2, which holds the record kept through the gap.
            directory.track(1, pair_set(&local, 1, &other, 1)).unwrap();
            directory.track(2, pair_set(&local, 2, &peer, 2)).unwrap();
            assert!(knows(&directory, 2, &peer));

            // An older record at X is refused.
            directory.update_peers(vec![(Signed::Keyed(create_info(&peer_signer, x, 100)), 2)]);
            assert_eq!(directory.peers[&peer].ingress(), Some(&Ingress::Socket(y)));
        });
    }

    /// Checks that a peer that leaves every tracked set with no connection reserved is deleted
    /// with its records.
    #[test]
    fn test_peer_in_no_set_without_a_reservation_is_deleted() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 1);
            let peer_signer = PrivateKey::from_seed(1);
            let other = PrivateKey::from_seed(2).public_key();
            directory.track(0, pair_set(&local, 1, &peer, 1)).unwrap();
            directory.update_peers(vec![(
                Signed::Keyed(create_info(&peer_signer, test_socket(), 200)),
                1,
            )]);
            directory.track(1, pair_set(&local, 1, &other, 1)).unwrap();
            assert!(!directory.peers.contains_key(&peer));
        });
    }

    /// Checks what a node that no tracked set names admits from a peer that is one set behind,
    /// as a bootstrapper does for a validator. The link runs under the oldest suite of the
    /// peer. The peer dials under its middle suite, which is ahead of the link, and is admitted
    /// under any own key. Once the link runs under the middle suite, the oldest suite cannot
    /// replace it.
    ///
    /// ```text
    ///   suites of the peer   12   11   10     sets 2, 1, 0. No set names the local node
    ///   link (7, 10)         admits 12 and 11 under any own key
    ///   link (7, 11)         admits 12
    /// ```
    #[test]
    fn test_node_no_set_names_admits_an_intermediate_peer_suite() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, _, peer) = paired_directory(&context, 3);
            let under = |suite: u8| Pair {
                own: Some(7),
                peer: suite,
            };

            // The peer connects under its oldest suite. Two newer sets follow.
            directory.track(0, suited_set(&[&peer], 10)).unwrap();
            let old = directory
                .accept(&peer, under(10))
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 7, false), ConnectResult::Session);
            directory.track(1, suited_set(&[&peer], 11)).unwrap();
            directory.track(2, suited_set(&[&peer], 12)).unwrap();
            context.sleep(Duration::from_millis(100)).await;

            // The peer has learned set 1 only and dials under suite 11.
            let decision = directory.acceptable(&peer);
            assert_eq!(decision.pairs, [(12, None), (11, None)]);
            let _replacement = directory
                .listen(&peer, under(11), &decision)
                .expect("the suite ahead of the link must reserve");
            assert_eq!(
                directory.connect(&peer, 7, false),
                ConnectResult::Replacement
            );
            assert!(directory.release(old.metadata().clone(), old.id()));
            context.sleep(Duration::from_millis(100)).await;

            // Only the newest suite is ahead of the link now. The oldest cannot replace it.
            let decision = directory.acceptable(&peer);
            assert_eq!(decision.pairs, [(12, None)]);
            assert!(directory.listen(&peer, under(10), &decision).is_none());
        });
    }

    /// Checks that a handshake is reserved under the decision taken for its own claim: a
    /// replacement admitted before a set reverses the ranking is reserved and connects, although
    /// a second claim with the same name, decided after that set, is told nothing and a
    /// handshake answered under that second decision would be refused.
    #[test]
    fn test_handshake_keeps_the_decision_of_its_claim() {
        deterministic::Runner::default().start(|context| async move {
            let (mut directory, local, peer) = paired_directory(&context, 3);
            directory.track(0, pair_set(&local, 0, &peer, 0)).unwrap();
            let _session = directory
                .accept(&peer, inbound(0))
                .expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 0, false), ConnectResult::Session);
            context.sleep(Duration::from_millis(100)).await;

            // Set 1 ranks (1, 1) ahead of the connection, and the first claim is admitted.
            directory.track(1, pair_set(&local, 1, &peer, 1)).unwrap();
            let first = directory.acceptable(&peer);
            assert_eq!(first.pairs, [(1, Some(1))]);

            // Set 2 registers (0, 0) again, which ranks first now. A second claim is told nothing.
            directory.track(2, pair_set(&local, 0, &peer, 0)).unwrap();
            let second = directory.acceptable(&peer);
            assert!(second.pairs.is_empty());

            // The handshake of the first claim is reserved under its decision and connects. One
            // answered under the second decision is refused.
            assert!(directory.listen(&peer, inbound(1), &second).is_none());
            let _replacement = directory
                .listen(&peer, inbound(1), &first)
                .expect("the first handshake must reserve");
            assert_eq!(
                directory.connect(&peer, 1, false),
                ConnectResult::Replacement
            );
        });
    }
}
