use super::{Metadata, Reservation, metrics::Metrics, record::Record};
use crate::{
    Ingress, PeerSetUpdate, TrackedPeers,
    authenticated::{
        Pairs, Suite,
        dialing::{
            ConnectResult, Decision, DialStatus, Dialable, Local, Pair, ReserveResult, Slot,
            Status, Teardown, earliest, remember,
        },
        lookup::actors::tracker::ingress::Releaser,
    },
    types::Address,
    utils::PeerSetsAtIndex as PeerSetsAtIndexBase,
};
use commonware_runtime::{Clock, Metrics as RuntimeMetrics, Spawner, telemetry::metrics::GaugeExt};
use commonware_utils::{
    Array, IpAddrExt, PrioritySet, SystemTimeExt,
    ordered::{Map, Set},
};
use rand_core::Rng;
use std::{
    collections::{BTreeMap, HashMap, HashSet, hash_map::Entry},
    net::IpAddr,
    num::NonZeroUsize,
    time::{Duration, SystemTime},
};
use tracing::{debug, warn};

/// Primary and secondary [`Set`] at one peer set index.
type PeerSetsAtIndex<N> = PeerSetsAtIndexBase<Set<N>, Set<N>>;

/// Configuration for the [Directory].
pub struct Config {
    /// Whether private IPs are connectable.
    pub allow_private_ips: bool,

    /// Whether DNS-based ingress addresses are allowed.
    pub allow_dns: bool,

    /// Whether to skip IP verification for incoming connections (allows unknown IPs).
    pub bypass_ip_check: bool,

    /// The maximum number of peer sets to track.
    pub max_sets: NonZeroUsize,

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

    /// The name of the local node. Its record holds the suite each tracked peer set registers
    /// for it.
    myself: N,

    /// Tells which suites can be the two suites of one connection.
    pairs: Pairs<S>,

    /// The latest suite of each protocol a peer set registered for the local node, kept after
    /// its set is evicted. Suites that pair with each other are one protocol.
    last: Vec<S>,

    /// The maximum number of peer sets to track.
    max_sets: NonZeroUsize,

    /// Whether private IPs are connectable.
    pub allow_private_ips: bool,

    /// Whether DNS-based ingress addresses are allowed.
    allow_dns: bool,

    /// Whether to skip IP verification for incoming connections (allows unknown IPs).
    bypass_ip_check: bool,

    /// Duration after which a blocked peer is allowed to reconnect.
    block_duration: Duration,

    /// Minimum duration between reservations for a given peer.
    peer_connection_cooldown: Duration,

    /// Minimum duration between the end of a failed dial of a peer with several pairs to dial
    /// and its next dial.
    handshake_interval: Duration,

    /// The records of all peers.
    peers: HashMap<N, Record<S>>,

    /// Primary and secondary peer sets indexed by peer set ID.
    peer_sets: BTreeMap<u64, PeerSetsAtIndex<N>>,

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
    /// Create a new set of records using the given local node information.
    pub fn init(
        context: E,
        myself: N,
        cfg: Config,
        releaser: Releaser<N, S>,
        pairs: Pairs<S>,
    ) -> Self {
        // Create the list of peers and add myself.
        let mut peers = HashMap::new();
        peers.insert(myself.clone(), Record::myself());

        let metrics = Metrics::init(&context);
        let _ = metrics.tracked.try_set(peers.len() - 1); // Exclude self

        Self {
            context,
            myself,
            pairs,
            last: Vec::new(),
            max_sets: cfg.max_sets,
            allow_private_ips: cfg.allow_private_ips,
            allow_dns: cfg.allow_dns,
            bypass_ip_check: cfg.bypass_ip_check,
            block_duration: cfg.block_duration,
            peer_connection_cooldown: cfg.peer_connection_cooldown,
            handshake_interval: cfg.handshake_interval,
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
            if matches!(metadata, Metadata::Dialer(_)) {
                self.metrics
                    .replacement_failures
                    .get_or_create_by(peer)
                    .inc();
            }
            return false;
        }
        if record.status() != Status::Active {
            self.metrics.connected.remove_by(peer);
        }
        self.delete_if_needed(peer);
        true
    }

    /// Returns whether the peer's session and replacement must be closed because the peer is
    /// blocked or not tracked, or because the connection is stale.
    pub fn teardown(&self, peer: &N) -> Teardown {
        if self.is_blocked(peer) {
            return Teardown::ALL;
        }
        self.peers.get(peer).map_or(Teardown::ALL, Record::teardown)
    }

    /// Returns which of the peer's connections reservation `id` holds, or `None` if the peer
    /// does not hold it.
    pub fn slot(&self, peer: &N, id: u64) -> Option<Slot> {
        self.peers.get(peer)?.slot(id)
    }

    /// Returns the suites of the local node, which the pairs to reach a peer under are built
    /// from.
    fn local(&self) -> Local<'_, S> {
        let own = self
            .peers
            .get(&self.myself)
            .map_or(&[][..], |record| record.registered());
        Local::new(own, &self.last, self.pairs)
    }

    /// Marks the reserved connection of a peer as connected under the own suite `own` its
    /// handshake used.
    ///
    /// Returns [ConnectResult::Replacement] if the peer was already connected. The new
    /// connection then replaces the old one once the old one is released. Returns
    /// [ConnectResult::Rejected] if the peer's address changed since the reservation, or if no
    /// tracked peer set registers its peer suite now. A replacement is not ranked again: it was
    /// judged when it was reserved, and the listener switches to it without hearing from the
    /// dialer again ([Sessions::connect](crate::authenticated::dialing::Sessions::connect)).
    ///
    /// # Panics
    ///
    /// Panics if the peer has no record or if the peer has no reserved connection.
    pub fn connect(&mut self, peer: &N, own: S) -> ConnectResult {
        let record = self.peers.get_mut(peer).unwrap();
        let result = record.connect(own);
        if result == ConnectResult::Session {
            let _ = self
                .metrics
                .connected
                .get_or_create_by(peer)
                .try_set(self.context.current().epoch_millis());
        }
        result
    }

    /// Track new primary and secondary peer sets for the given index.
    ///
    /// Returns peers whose connection state must be torn down because they were removed from all
    /// tracked peer sets, had their address changed, or are connected under a suite that no tracked
    /// peer set registers.
    ///
    /// Returns `None` if the index is invalid.
    pub fn track(
        &mut self,
        index: u64,
        peers: TrackedPeers<Map<N, (Address, S)>>,
    ) -> Option<Set<N>> {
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

        // Create and store new primary peer set (all peers are tracked regardless of address
        // validity).
        let mut kill_peers = Vec::new();
        for (primary, (addr, suite)) in &peers.primary {
            let record = match self.peers.entry(primary.clone()) {
                Entry::Occupied(entry) => {
                    let entry = entry.into_mut();
                    if entry.update(addr.clone()) {
                        self.metrics.updates.get_or_create_by(primary).inc();
                        if entry.is_reserved_or_connected() {
                            kill_peers.push(primary.clone());
                        }
                    }
                    entry
                }
                Entry::Vacant(entry) => {
                    self.metrics.tracked.inc();
                    entry.insert(Record::known(addr.clone()))
                }
            };
            record.register(index, suite.clone());
            record.increment_primary();
            if *primary == self.myself {
                remember(self.pairs, &mut self.last, suite);
            }
        }

        // Peers in both primary and secondary are stored as primary only.
        for (secondary, (addr, suite)) in &peers.secondary {
            if peers.primary.position(secondary).is_some() {
                continue;
            }
            let record = match self.peers.entry(secondary.clone()) {
                Entry::Occupied(entry) => {
                    let entry = entry.into_mut();
                    if entry.update(addr.clone()) {
                        self.metrics.updates.get_or_create_by(secondary).inc();
                        if entry.is_reserved_or_connected() {
                            kill_peers.push(secondary.clone());
                        }
                    }
                    entry
                }
                Entry::Vacant(entry) => {
                    self.metrics.tracked.inc();
                    entry.insert(Record::known(addr.clone()))
                }
            };
            record.register(index, suite.clone());
            record.increment_secondary();
            if *secondary == self.myself {
                remember(self.pairs, &mut self.last, suite);
            }
        }
        let secondary_set = Set::from_iter_dedup(
            peers
                .secondary
                .keys()
                .iter()
                .filter(|k| peers.primary.position(k).is_none())
                .cloned(),
        );
        let primary_keys_set = peers.primary.into_keys();
        self.peer_sets.insert(
            index,
            PeerSetsAtIndex {
                primary: primary_keys_set,
                secondary: secondary_set,
            },
        );

        // Remove oldest tracked peer sets if necessary.
        while self.peer_sets.len() > self.max_sets.get() {
            let (removed_index, sets) = self.peer_sets.pop_first().unwrap();
            debug!(index = removed_index, "removed oldest tracked peer sets");
            sets.primary.into_iter().for_each(|primary| {
                let record = self.peers.get_mut(&primary).unwrap();
                record.decrement_primary();
                record.unregister(removed_index);
                self.queue_if_needs_teardown(&primary, &mut kill_peers);
            });
            sets.secondary.into_iter().for_each(|secondary| {
                let record = self.peers.get_mut(&secondary).unwrap();
                record.decrement_secondary();
                record.unregister(removed_index);
                self.queue_if_needs_teardown(&secondary, &mut kill_peers);
            });
        }

        // Start each peer whose dial order this registration changed again at its preferred
        // pair. The suites of the local node are part of every order.
        let own = self.local().own.to_vec();
        let local = Local::new(&own, &self.last, self.pairs);
        for record in self.peers.values_mut() {
            record.reorder(&local);
        }

        Some(Set::from_iter_dedup(kill_peers))
    }

    /// Update a tracked peer's address, keeping its suites.
    ///
    /// Returns `true` if the peer exists and the address actually changed.
    /// The caller should sever any existing connection to this peer since it
    /// was established to the old address.
    ///
    /// Returns `false` if the peer has no record, is ourselves, or the
    /// new address is identical to the existing one.
    pub fn overwrite(&mut self, peer: &N, address: Address) -> bool {
        let Some(record) = self.peers.get_mut(peer) else {
            return false;
        };
        record.update(address)
    }

    /// Gets the peer set (primary and secondary) at the given index.
    pub fn get_peer_set(&self, index: u64) -> Option<TrackedPeers<Set<N>>> {
        let entry = self.peer_sets.get(&index)?;
        Some(TrackedPeers::new(
            entry.primary.clone(),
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
    /// Returns the reservation with the address to dial and the pair to dial it under: the next candidate in
    /// dial order ([Record::target]). That is the preferred pair first, an older pair that a
    /// tracked set registers for both nodes after each failed dial, and for a connected peer
    /// only a pair ahead of the one it is connected under, to replace that connection.
    ///
    /// Returns `None` if the peer is not dialable or cannot be reserved. The dialer works from a
    /// [Self::dialable] snapshot that may predate changes to the peer's record. So a peer with
    /// several pairs to dial is checked again here: its dial waits for the handshake interval
    /// from the end of its last failed dial ([Record::held]). A dial that waits reserves
    /// nothing and leaves the pair that is next in place.
    pub fn dial(&mut self, peer: &N) -> Option<(Reservation<N, S>, Ingress, Pair<S>)> {
        // The reservation enforces the cooldown.
        let record = self.peers.get(peer)?;
        let local = self.local();
        let pair = record.outbound(self.allow_private_ips, self.allow_dns, &local)?;
        if record.held(self.context.current(), self.handshake_interval, &local) {
            return None;
        }
        let ingress = record.ingress()?;
        let reservation = self.reserve(Metadata::Dialer(peer.clone()), pair.clone(), None)?;
        Some((reservation, ingress, pair))
    }

    /// Attempt to reserve a peer for the listener after a handshake under `pair`, which the
    /// listener answered under `decision` ([Self::acceptable]).
    ///
    /// Returns `Some` on success, `None` otherwise.
    pub fn listen(
        &mut self,
        peer: &N,
        source_ip: IpAddr,
        pair: Pair<S>,
        decision: &Decision<S>,
    ) -> Option<Reservation<N, S>> {
        // Re-check the source IP when reserving. The handshake's earlier acceptability check may
        // be stale if the peer's address changed. The reservation checks the peer suite and the
        // pair under what the listener admitted before the handshake, without ranking it again.
        // It enforces the cooldown and counts a reservation it turns down for it.
        let record = self.peers.get(peer)?;
        if !record.reachable(source_ip, self.bypass_ip_check) {
            return None;
        }
        self.reserve(Metadata::Listener(peer.clone()), pair, Some(decision))
    }

    /// Asks what the listener would be told for the peer and reserves a handshake under `pair`
    /// under that answer, as a listener does when no time passes between the two.
    #[cfg(test)]
    pub fn accept(
        &mut self,
        peer: &N,
        source_ip: IpAddr,
        pair: Pair<S>,
    ) -> Option<Reservation<N, S>> {
        let decision = self.acceptable(peer, source_ip);
        self.listen(peer, source_ip, pair, &decision)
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
    pub fn all(&self) -> TrackedPeers<Set<N>> {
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
            Set::from_iter_dedup(primary),
            Set::from_iter_dedup(secondary),
        )
    }

    /// Returns true if the peer is eligible for connection.
    ///
    /// A peer is eligible if it is in a peer set, not blocked, and not ourselves.
    /// This does NOT check IP validity - that is done separately for dialing (ingress)
    /// and accepting (egress).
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
    ///   no connection   every suite a tracked set registers for it, under any own key
    ///   connected       exactly the candidate pairs preferred over the pair of the
    ///                   connection, to replace it. Also each newer suite of the peer that
    ///                   no tracked set names the local node under, under any own key.
    ///                   None while the cooldown runs
    /// ```
    ///
    /// Checks eligibility (peer set membership), blocked status, egress IP match (if not bypass_ip_check),
    /// and connection status.
    pub fn acceptable(&self, peer: &N, source_ip: IpAddr) -> Decision<S> {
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
            .filter(|record| record.reachable(source_ip, self.bypass_ip_check))
            .map_or(refused, |record| record.decide(now, &self.local()))
    }

    /// Return egress IPs we should listen for (accept incoming connections from).
    ///
    /// Only includes IPs from peers that are:
    /// - Currently eligible (not blocked, in a peer set)
    /// - Have a valid egress IP (global, or private IPs are allowed)
    pub fn listenable(&self) -> HashSet<IpAddr> {
        self.peers
            .iter()
            .filter(|(peer, r)| !self.is_blocked(peer) && r.eligible())
            .filter_map(|(_, r)| r.egress_ip())
            .filter(|ip| self.allow_private_ips || IpAddrExt::is_global(ip))
            .collect()
    }

    /// Returns the peers that are currently blocked.
    pub fn blocked_peers(&self) -> Set<N> {
        let now = self.context.current();
        Set::from_iter_dedup(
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

#[cfg(test)]
mod tests {
    use crate::{
        Ingress, TrackedPeers,
        authenticated::{
            dialing::Pair,
            lookup::actors::tracker::{directory::Directory, ingress::Message},
        },
        types::Address,
    };
    use commonware_actor::mailbox;
    use commonware_cryptography::{Signer, ed25519};
    use commonware_runtime::{Clock, Metrics as _, Runner, Supervisor as _, deterministic};
    use commonware_utils::{
        NZUsize, SystemTimeExt, hostname,
        ordered::{Map, Set},
    };
    use rstest::rstest;
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    /// Returns the pair of a connection the listener answered: the peer authenticated under
    /// `suite` and the local node under the same suite.
    fn inbound<S: Clone>(suite: S) -> Pair<S> {
        Pair {
            own: Some(suite.clone()),
            peer: suite,
        }
    }

    fn addr(socket: SocketAddr) -> Address {
        Address::Symmetric(socket)
    }

    fn primary(
        map: Map<ed25519::PublicKey, Address>,
    ) -> TrackedPeers<Map<ed25519::PublicKey, (Address, ())>> {
        TrackedPeers::from(map).map(|_, address| (address, ()))
    }

    /// Returns peer sets that register every address under the unit suite.
    fn tracked(
        primary: Map<ed25519::PublicKey, Address>,
        secondary: Map<ed25519::PublicKey, Address>,
    ) -> TrackedPeers<Map<ed25519::PublicKey, (Address, ())>> {
        TrackedPeers::new(primary, secondary).map(|_, address| (address, ()))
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
    ) -> super::Releaser<C, S> {
        let (tx, _rx) = mailbox::new::<Message<C, S>>(metrics, NZUsize!(1024));
        super::Releaser::new(tx)
    }

    #[test]
    fn test_track_only_returns_live_peers_for_teardown() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(1),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1235);
        let pk_2 = ed25519::PrivateKey::from_seed(2).public_key();
        let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1236);
        let pk_3 = ed25519::PrivateKey::from_seed(3).public_key();
        let addr_3 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1237);

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);

            let kill_peers = directory
                .track(
                    0,
                    primary(
                        [(pk_1.clone(), addr(addr_1)), (pk_2.clone(), addr(addr_2))]
                            .try_into()
                            .unwrap(),
                    ),
                )
                .unwrap();
            assert!(
                kill_peers.is_empty(),
                "No peers should need teardown on first set"
            );

            let kill_peers = directory
                .track(
                    1,
                    primary(
                        [(pk_2.clone(), addr(addr_2)), (pk_3.clone(), addr(addr_3))]
                            .try_into()
                            .unwrap(),
                    ),
                )
                .unwrap();
            assert!(
                kill_peers.is_empty(),
                "Inert deleted records should not need teardown"
            );

            let kill_peers = directory
                .track(
                    2,
                    primary([(pk_3.clone(), addr(addr_3))].try_into().unwrap()),
                )
                .unwrap();
            assert!(
                kill_peers.is_empty(),
                "Inert deleted records should not need teardown"
            );

            let kill_peers = directory
                .track(
                    3,
                    primary([(pk_3.clone(), addr(addr_3))].try_into().unwrap()),
                )
                .unwrap();
            assert!(kill_peers.is_empty(), "No peers should be killed");
        });
    }

    #[test]
    fn test_track_kills_connected_peer_removed_from_sets() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(1),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1235);
        let pk_2 = ed25519::PrivateKey::from_seed(2).public_key();
        let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1236);

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);

            directory
                .track(
                    0,
                    primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
                )
                .unwrap();
            let reservation = directory
                .accept(&pk_1, addr_1.ip(), inbound(()))
                .expect("peer should reserve");
            directory.connect(&pk_1, ());

            let kill_peers = directory
                .track(
                    1,
                    primary([(pk_2.clone(), addr(addr_2))].try_into().unwrap()),
                )
                .unwrap();

            assert_eq!(kill_peers, Set::try_from([pk_1.clone()]).unwrap());
            let record = directory.peers.get(&pk_1).unwrap();
            assert!(!record.deletable());
            directory.release(reservation.metadata().clone(), reservation.id());
            assert!(!directory.peers.contains_key(&pk_1));
            assert_eq!(reservation.metadata().name(), &pk_1);
        });
    }

    #[test]
    fn test_secondary_sets_remain_until_eviction() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(2),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let primary_0 = ed25519::PrivateKey::from_seed(1).public_key();
        let primary_0_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1235);
        let primary_1 = ed25519::PrivateKey::from_seed(2).public_key();
        let primary_1_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1236);
        let primary_2 = ed25519::PrivateKey::from_seed(3).public_key();
        let primary_2_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1237);
        let secondary_0 = ed25519::PrivateKey::from_seed(4).public_key();
        let secondary_0_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1238);
        let secondary_1 = ed25519::PrivateKey::from_seed(5).public_key();
        let secondary_1_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1239);

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);

            assert!(
                directory
                    .track(
                        0,
                        tracked(
                            [(primary_0, addr(primary_0_addr))].try_into().unwrap(),
                            [(secondary_0.clone(), addr(secondary_0_addr))]
                                .try_into()
                                .unwrap(),
                        ),
                    )
                    .is_some()
            );
            assert!(directory.eligible(&secondary_0));

            assert!(
                directory
                    .track(
                        1,
                        tracked(
                            [(primary_1, addr(primary_1_addr))].try_into().unwrap(),
                            [(secondary_1.clone(), addr(secondary_1_addr))]
                                .try_into()
                                .unwrap(),
                        ),
                    )
                    .is_some()
            );
            assert!(directory.eligible(&secondary_0));
            assert!(directory.eligible(&secondary_1));

            assert!(
                directory
                    .track(
                        2,
                        primary([(primary_2, addr(primary_2_addr))].try_into().unwrap(),),
                    )
                    .is_some()
            );
            assert!(!directory.peers.contains_key(&secondary_0));
            assert!(directory.eligible(&secondary_1));
        });
    }

    #[test]
    fn test_track_overwrite() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let my_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1235);
        let addr_4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1238);
        let pk_2 = ed25519::PrivateKey::from_seed(2).public_key();
        let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1236);
        let pk_3 = ed25519::PrivateKey::from_seed(3).public_key();
        let addr_3 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1237);

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk.clone(),
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            directory.track(
                0,
                primary(
                    [(pk_1.clone(), addr(addr_1)), (pk_2.clone(), addr(addr_2))]
                        .try_into()
                        .unwrap(),
                ),
            );
            assert!(directory.peers.get(&my_pk).unwrap().ingress().is_none());
            assert_eq!(
                directory.peers.get(&pk_1).unwrap().ingress(),
                Some(Ingress::Socket(addr_1))
            );
            assert_eq!(
                directory.peers.get(&pk_2).unwrap().ingress(),
                Some(Ingress::Socket(addr_2))
            );
            assert!(!directory.peers.contains_key(&pk_3));
            assert_eq!(
                metric_value(
                    &context.encode(),
                    "directory_updates_total",
                    &pk_1.to_string()
                ),
                None
            );

            directory.track(
                1,
                primary([(pk_1.clone(), addr(addr_4))].try_into().unwrap()),
            );
            assert!(directory.peers.get(&my_pk).unwrap().ingress().is_none());
            assert_eq!(
                directory.peers.get(&pk_1).unwrap().ingress(),
                Some(Ingress::Socket(addr_4))
            );
            assert_eq!(
                directory.peers.get(&pk_2).unwrap().ingress(),
                Some(Ingress::Socket(addr_2))
            );
            assert!(!directory.peers.contains_key(&pk_3));
            assert_eq!(
                metric_value(
                    &context.encode(),
                    "directory_updates_total",
                    &pk_1.to_string()
                ),
                Some(1)
            );

            directory.track(
                2,
                primary([(my_pk.clone(), addr(addr_3))].try_into().unwrap()),
            );
            assert!(directory.peers.get(&my_pk).unwrap().ingress().is_none());
            assert_eq!(
                directory.peers.get(&pk_1).unwrap().ingress(),
                Some(Ingress::Socket(addr_4))
            );
            assert_eq!(
                directory.peers.get(&pk_2).unwrap().ingress(),
                Some(Ingress::Socket(addr_2))
            );
            assert!(!directory.peers.contains_key(&pk_3));

            let kill_peers = directory
                .track(
                    3,
                    primary([(my_pk.clone(), addr(my_addr))].try_into().unwrap()),
                )
                .unwrap();
            assert!(kill_peers.is_empty());

            let kill_peers = directory
                .track(
                    4,
                    primary([(my_pk.clone(), addr(addr_3))].try_into().unwrap()),
                )
                .unwrap();
            assert!(kill_peers.is_empty());

            let result = directory.track(
                0,
                primary(
                    [(pk_1.clone(), addr(addr_1)), (pk_2.clone(), addr(addr_2))]
                        .try_into()
                        .unwrap(),
                ),
            );
            assert!(result.is_none());
        });
    }

    #[test]
    fn test_track_updates_metric_for_secondary_address_change() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1235);
        let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1236);

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            directory
                .track(
                    0,
                    tracked(
                        Map::default(),
                        [(pk_1.clone(), addr(addr_1))].try_into().unwrap(),
                    ),
                )
                .unwrap();
            assert_eq!(
                metric_value(
                    &context.encode(),
                    "directory_updates_total",
                    &pk_1.to_string()
                ),
                None
            );

            directory
                .track(
                    1,
                    tracked(
                        Map::default(),
                        [(pk_1.clone(), addr(addr_2))].try_into().unwrap(),
                    ),
                )
                .unwrap();
            assert_eq!(
                metric_value(
                    &context.encode(),
                    "directory_updates_total",
                    &pk_1.to_string()
                ),
                Some(1)
            );
        });
    }

    #[test]
    fn test_track_primary_secondary_overlap_deduplicates() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let primary_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);
        let secondary_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 2235);

        runtime.start(|context| async move {
            // Same pk in primary and secondary maps; deduplicated as primary only.
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);

            let kill_peers = directory
                .track(
                    0,
                    tracked(
                        [(pk_1.clone(), addr(primary_addr))].try_into().unwrap(),
                        [(pk_1.clone(), addr(secondary_addr))].try_into().unwrap(),
                    ),
                )
                .unwrap();

            assert!(kill_peers.is_empty());
            assert_eq!(directory.latest_set_index(), Some(0));
            let peer_set = directory.get_peer_set(0).unwrap();
            assert_eq!(peer_set.primary, [pk_1.clone()].try_into().unwrap());
            assert!(
                peer_set.secondary.is_empty(),
                "overlap peer is deduplicated as primary only"
            );
            assert!(directory.eligible(&pk_1));
            assert_eq!(
                directory.peers.get(&pk_1).unwrap().ingress(),
                Some(Ingress::Socket(primary_addr))
            );
            assert_eq!(directory.all().primary, [pk_1.clone()].try_into().unwrap());
            assert!(directory.all().secondary.is_empty());
            assert_eq!(directory.dialable().peers, vec![pk_1.clone()]);
            let rec = directory.peers.get(&pk_1).unwrap();
            assert_eq!(rec.primary_sets(), 1);
            assert_eq!(rec.secondary_sets(), 0);
        });
    }

    #[test]
    fn test_demotion_from_primary_to_secondary() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(2),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_x = ed25519::PrivateKey::from_seed(1).public_key();
        let pk_y = ed25519::PrivateKey::from_seed(2).public_key();
        let addr_x = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1000);
        let addr_y = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 2000);

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);

            // Index 0: X is primary, Y is secondary.
            directory
                .track(
                    0,
                    tracked(
                        [(pk_x.clone(), addr(addr_x))].try_into().unwrap(),
                        [(pk_y.clone(), addr(addr_y))].try_into().unwrap(),
                    ),
                )
                .unwrap();
            assert_eq!(directory.peers.get(&pk_x).unwrap().primary_sets(), 1);
            assert_eq!(directory.peers.get(&pk_x).unwrap().secondary_sets(), 0);
            assert_eq!(directory.peers.get(&pk_y).unwrap().primary_sets(), 0);
            assert_eq!(directory.peers.get(&pk_y).unwrap().secondary_sets(), 1);

            // Index 1: X is demoted to secondary, Y is promoted to primary.
            directory
                .track(
                    1,
                    tracked(
                        [(pk_y.clone(), addr(addr_y))].try_into().unwrap(),
                        [(pk_x.clone(), addr(addr_x))].try_into().unwrap(),
                    ),
                )
                .unwrap();

            // Both indices are retained (max_sets=2).
            // X: primary in set 0, secondary in set 1.
            assert_eq!(directory.peers.get(&pk_x).unwrap().primary_sets(), 1);
            assert_eq!(directory.peers.get(&pk_x).unwrap().secondary_sets(), 1);
            // Y: secondary in set 0, primary in set 1.
            assert_eq!(directory.peers.get(&pk_y).unwrap().primary_sets(), 1);
            assert_eq!(directory.peers.get(&pk_y).unwrap().secondary_sets(), 1);

            // Aggregate view: both are primary (primary-wins across sets).
            let agg = directory.all();
            assert!(agg.primary.position(&pk_x).is_some());
            assert!(agg.primary.position(&pk_y).is_some());
            assert!(agg.secondary.is_empty());

            // Index 2: only Y is primary, X is secondary. This evicts index 0.
            directory
                .track(
                    2,
                    tracked(
                        [(pk_y.clone(), addr(addr_y))].try_into().unwrap(),
                        [(pk_x.clone(), addr(addr_x))].try_into().unwrap(),
                    ),
                )
                .unwrap();

            // Index 0 evicted. X lost its primary from index 0.
            // X: primary_sets=0, secondary_sets=2 (from indices 1 and 2).
            assert_eq!(directory.peers.get(&pk_x).unwrap().primary_sets(), 0);
            assert_eq!(directory.peers.get(&pk_x).unwrap().secondary_sets(), 2);
            // Y: primary_sets=2, secondary_sets=0 (secondary from index 0 was evicted).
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
    fn test_track_primary_wins_conflicting_overlap_when_updating_existing_address() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::ZERO,
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let old_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);
        let new_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 2235);

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);

            let initial_kill = directory
                .track(
                    0,
                    primary([(pk_1.clone(), addr(old_addr))].try_into().unwrap()),
                )
                .unwrap();
            assert!(initial_kill.is_empty());
            let reservation = directory
                .accept(&pk_1, old_addr.ip(), inbound(()))
                .expect("peer should reserve");
            directory.connect(&pk_1, ());

            let kill_peers = directory
                .track(
                    1,
                    tracked(
                        [(pk_1.clone(), addr(new_addr))].try_into().unwrap(),
                        [(pk_1.clone(), addr(old_addr))].try_into().unwrap(),
                    ),
                )
                .unwrap();

            assert_eq!(kill_peers, Set::try_from([pk_1.clone()]).unwrap());
            assert_eq!(directory.latest_set_index(), Some(1));
            assert_eq!(
                directory.get_peer_set(1).unwrap().primary,
                [pk_1.clone()].try_into().unwrap()
            );
            assert_eq!(
                directory.peers.get(&pk_1).unwrap().ingress(),
                Some(Ingress::Socket(new_addr))
            );
            assert_eq!(directory.all().primary, [pk_1.clone()].try_into().unwrap());
            directory.release(reservation.metadata().clone(), reservation.id());
            assert_eq!(directory.dialable().peers, vec![pk_1.clone()]);
            assert_eq!(directory.dial(&pk_1).unwrap().1, Ingress::Socket(new_addr));
            assert!(directory.listenable().contains(&new_addr.ip()));
            assert!(!directory.listenable().contains(&old_addr.ip()));
        });
    }

    #[test]
    fn test_all_cross_index_primary_wins_for_overlap_peer() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_a = ed25519::PrivateKey::from_seed(31).public_key();
        let pk_b = ed25519::PrivateKey::from_seed(32).public_key();
        let pk_overlap = ed25519::PrivateKey::from_seed(33).public_key();
        let pk_sec = ed25519::PrivateKey::from_seed(34).public_key();

        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 4001);
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 4002);
        let addr_overlap_p = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), 4003);
        let addr_overlap_s = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), 5003);
        let addr_sec = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)), 4004);

        runtime.start(|context| async move {
            // pk_overlap: primary in set 0 (address addr_overlap_p), secondary in set 1 (addr_overlap_s).
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);

            assert!(
                directory
                    .track(
                        10,
                        primary(
                            [
                                (pk_a.clone(), addr(addr_a)),
                                (pk_overlap.clone(), addr(addr_overlap_p)),
                            ]
                            .try_into()
                            .unwrap(),
                        ),
                    )
                    .is_some()
            );
            assert!(
                directory
                    .track(
                        11,
                        tracked(
                            [(pk_b.clone(), addr(addr_b))].try_into().unwrap(),
                            [
                                (pk_overlap.clone(), addr(addr_overlap_s)),
                                (pk_sec.clone(), addr(addr_sec)),
                            ]
                            .try_into()
                            .unwrap(),
                        ),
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
    fn test_connected_metric_tracks_active_peers() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(1),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1235);

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );
            directory
                .track(
                    0,
                    primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
                )
                .unwrap();

            let _reservation = directory
                .accept(&pk_1, addr_1.ip(), inbound(()))
                .expect("peer should reserve");
            let connected_at: i64 = context.current().epoch_millis().try_into().unwrap();
            directory.connect(&pk_1, ());

            context.sleep(Duration::from_secs(5)).await;

            let metrics = context.encode();
            assert_eq!(
                metric_value(&metrics, "directory_connected", &pk_1.to_string()),
                Some(connected_at)
            );

            directory.release(super::Metadata::Listener(pk_1.clone()), _reservation.id());

            let metrics = context.encode();
            assert_eq!(
                metric_value(&metrics, "directory_connected", &pk_1.to_string()),
                None
            );
        });
    }

    /// Checks that the replacement failures of a peer count only the replacements we dialed that
    /// were released while the peer kept its connection.
    #[test]
    fn test_replacement_failures_metric_counts_released_replacement_dials() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let cooldown = Duration::from_millis(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(2),
            peer_connection_cooldown: cooldown,
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1235);

        runtime.start(|context| async move {
            let mut directory = Directory::<_, _, u8>::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );
            let suited = |suite: u8| {
                let peers: Map<_, _> = [(pk_1.clone(), addr(addr_1))].try_into().unwrap();
                TrackedPeers::from(peers).map(|_, address| (address, suite))
            };
            let failures = || {
                metric_value(
                    &context.encode(),
                    "directory_replacement_failures_total",
                    &pk_1.to_string(),
                )
            };

            // A dial released while the peer has no connection is not a replacement.
            directory.track(0, suited(1)).unwrap();
            let (first, _, _) = directory.dial(&pk_1).expect("peer must reserve");
            assert!(directory.release(first.metadata().clone(), first.id()));
            assert_eq!(failures(), None);

            // Dial the peer under suite 1 and connect.
            context.sleep(cooldown * 2).await;
            let (old, _, _) = directory.dial(&pk_1).expect("peer must reserve");
            assert_eq!(directory.connect(&pk_1, 0), super::ConnectResult::Session);

            // A replacement we dialed under suite 2 is released next to the connection.
            directory.track(1, suited(2)).unwrap();
            context.sleep(cooldown * 2).await;
            let (failed, _, suite) = directory
                .dial(&pk_1)
                .expect("peer must reserve a replacement");
            assert_eq!(suite.peer, 2);
            assert!(!directory.release(failed.metadata().clone(), failed.id()));
            assert_eq!(failures(), Some(1));

            // A replacement the peer dialed is released next to the connection.
            context.sleep(cooldown * 2).await;
            let inbound = directory
                .accept(&pk_1, addr_1.ip(), inbound(2))
                .expect("peer must reserve a replacement");
            assert!(!directory.release(inbound.metadata().clone(), inbound.id()));
            assert_eq!(failures(), Some(1));

            // A replacement we dialed becomes the connection and is released as one.
            context.sleep(cooldown * 2).await;
            let (new, _, _) = directory
                .dial(&pk_1)
                .expect("peer must reserve a replacement");
            assert_eq!(
                directory.connect(&pk_1, 0),
                super::ConnectResult::Replacement
            );
            assert!(directory.release(old.metadata().clone(), old.id()));
            assert!(directory.release(new.metadata().clone(), new.id()));
            assert_eq!(failures(), Some(1));
        });
    }

    #[test]
    fn test_blocked_peer_remains_blocked_on_update() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let block_duration = Duration::from_secs(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1235);
        let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2235);

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk.clone(),
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );
            directory.block(&pk_1);
            assert!(
                directory.blocked.contains(&pk_1),
                "Peer should be blocked after call to block"
            );
            // Address is preserved (blocking is tracked in PrioritySet)
            let record = directory.peers.get(&pk_1).unwrap();
            assert_eq!(
                record.ingress(),
                Some(Ingress::Socket(addr_1)),
                "Record still has address (blocking is at Directory level)"
            );

            // Update the address while blocked
            directory.track(
                1,
                primary([(pk_1.clone(), addr(addr_2))].try_into().unwrap()),
            );
            assert!(
                directory.blocked.contains(&pk_1),
                "Blocked peer should remain blocked after update"
            );
            // Address is updated
            let record = directory.peers.get(&pk_1).unwrap();
            assert_eq!(
                record.ingress(),
                Some(Ingress::Socket(addr_2)),
                "Record has updated address"
            );

            // Advance time past block duration and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Verify the peer is unblocked with the UPDATED address
            assert!(
                !directory.blocked.contains(&pk_1),
                "Peer should be unblocked after expiry"
            );
            let record = directory.peers.get(&pk_1).unwrap();
            assert_eq!(
                record.ingress(),
                Some(Ingress::Socket(addr_2)),
                "Unblocked peer should have the updated address"
            );
        });
    }

    #[test]
    fn test_asymmetric_addresses() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        // Create asymmetric address where ingress differs from egress
        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let ingress_socket = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8080);
        let egress_socket = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 9090);
        let asymmetric_addr = Address::Asymmetric {
            ingress: Ingress::Socket(ingress_socket),
            egress: egress_socket,
        };

        // Create another peer with DNS-based ingress
        let pk_2 = ed25519::PrivateKey::from_seed(2).public_key();
        let egress_socket_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)), 9090);
        let dns_addr = Address::Asymmetric {
            ingress: Ingress::Dns {
                host: hostname!("node.example.com"),
                port: 8080,
            },
            egress: egress_socket_2,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory =
                Directory::init(context, my_pk.clone(), config, releaser, |_, _| true);

            // Add set with asymmetric addresses
            let kill_peers = directory
                .track(
                    0,
                    primary(
                        [
                            (pk_1.clone(), asymmetric_addr.clone()),
                            (pk_2.clone(), dns_addr.clone()),
                        ]
                        .try_into()
                        .unwrap(),
                    ),
                )
                .unwrap();
            assert!(kill_peers.is_empty());

            // Verify peer 1 has correct ingress and egress
            let record_1 = directory.peers.get(&pk_1).unwrap();
            assert_eq!(
                record_1.ingress(),
                Some(Ingress::Socket(ingress_socket)),
                "Ingress should match the asymmetric address's ingress"
            );
            assert_eq!(
                record_1.egress_ip(),
                Some(egress_socket.ip()),
                "Egress IP should be from the egress socket"
            );

            // Verify peer 2 has DNS ingress and correct egress
            let record_2 = directory.peers.get(&pk_2).unwrap();
            assert_eq!(
                record_2.ingress(),
                Some(Ingress::Dns {
                    host: hostname!("node.example.com"),
                    port: 8080
                }),
                "Ingress should be DNS address"
            );
            assert_eq!(
                record_2.egress_ip(),
                Some(egress_socket_2.ip()),
                "Egress IP should be from the egress socket"
            );

            // Verify listenable() returns egress IPs for IP filtering
            let listenable = directory.listenable();
            assert!(
                listenable.contains(&egress_socket.ip()),
                "Listenable should contain peer 1's egress IP"
            );
            assert!(
                listenable.contains(&egress_socket_2.ip()),
                "Listenable should contain peer 2's egress IP"
            );
            assert!(
                !listenable.contains(&ingress_socket.ip()),
                "Listenable should NOT contain peer 1's ingress IP"
            );
        });
    }

    #[test]
    fn test_dns_addresses_registered_but_not_dialable_when_disabled() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();

        // DNS is disabled
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: false,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        // Create peers with different address types
        let pk_socket = ed25519::PrivateKey::from_seed(1).public_key();
        let socket_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8080);
        let socket_peer_addr = Address::Symmetric(socket_addr);

        let pk_dns = ed25519::PrivateKey::from_seed(2).public_key();
        let egress_socket = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 9090);
        let dns_peer_addr = Address::Asymmetric {
            ingress: Ingress::Dns {
                host: hostname!("node.example.com"),
                port: 8080,
            },
            egress: egress_socket,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);

            // Add set with both socket and DNS addresses
            let kill_peers = directory
                .track(
                    0,
                    primary(
                        [
                            (pk_socket.clone(), socket_peer_addr.clone()),
                            (pk_dns.clone(), dns_peer_addr.clone()),
                        ]
                        .try_into()
                        .unwrap(),
                    ),
                )
                .unwrap();
            assert!(kill_peers.is_empty());

            // Both peers should be in the peer set (for consistency)
            assert!(
                directory.peers.contains_key(&pk_socket),
                "Socket peer should be in the peer set"
            );
            assert!(
                directory.peers.contains_key(&pk_dns),
                "DNS peer should be in the peer set for consistency"
            );

            // Only socket peer should be dialable (DNS ingress invalid when disabled)
            let dialable = directory.dialable();
            assert_eq!(dialable.peers.len(), 1);
            assert_eq!(dialable.peers[0], pk_socket);
        });
    }

    #[test]
    fn test_private_egress_ip_in_peer_set_but_not_dialable_or_tracked() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();

        // Private IPs are NOT allowed
        let config = super::Config {
            allow_private_ips: false,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        // Create peer with public egress IP
        let pk_public = ed25519::PrivateKey::from_seed(1).public_key();
        let public_addr =
            Address::Symmetric(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 8080));

        // Create peer with private egress IP
        let pk_private = ed25519::PrivateKey::from_seed(2).public_key();
        let private_addr = Address::Symmetric(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            8080,
        ));

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);

            // Add set with both public and private egress IPs
            let kill_peers = directory
                .track(
                    0,
                    primary(
                        [
                            (pk_public.clone(), public_addr.clone()),
                            (pk_private.clone(), private_addr.clone()),
                        ]
                        .try_into()
                        .unwrap(),
                    ),
                )
                .unwrap();
            assert!(kill_peers.is_empty());

            // Both peers should be in the peer set (for consistency)
            assert!(
                directory.peers.contains_key(&pk_public),
                "Public peer should be in the peer set"
            );
            assert!(
                directory.peers.contains_key(&pk_private),
                "Private peer should be in the peer set for consistency"
            );

            // Only public peer should be dialable (private ingress IP not allowed)
            let dialable = directory.dialable();
            assert_eq!(dialable.peers.len(), 1);
            assert_eq!(dialable.peers[0], pk_public);

            // Verify listenable() only returns public IP (private IP excluded from filter)
            let listenable = directory.listenable();
            assert!(listenable.contains(&Ipv4Addr::new(8, 8, 8, 8).into()));
            assert!(!listenable.contains(&Ipv4Addr::new(10, 0, 0, 1).into()));
        });
    }

    #[test]
    fn test_listenable_ip_collision_eligible_wins() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        // Two peers with the same egress IP (simulating NAT scenario)
        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let pk_2 = ed25519::PrivateKey::from_seed(2).public_key();
        let shared_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let addr_1 = Address::Symmetric(SocketAddr::new(shared_ip, 8080));
        let addr_2 = Address::Symmetric(SocketAddr::new(shared_ip, 8081));

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            // Add both peers with the same IP
            directory.track(
                0,
                primary(
                    [(pk_1.clone(), addr_1), (pk_2.clone(), addr_2)]
                        .try_into()
                        .unwrap(),
                ),
            );

            // Both peers eligible: IP should be in listenable set
            let listenable = directory.listenable();
            assert!(
                listenable.contains(&shared_ip),
                "IP should be listenable when both peers are eligible"
            );

            // Block one peer
            directory.block(&pk_1);

            // One eligible, one blocked: IP should still be listenable
            let listenable = directory.listenable();
            assert!(
                listenable.contains(&shared_ip),
                "IP should be listenable when at least one peer is eligible"
            );

            // Block the other peer
            directory.block(&pk_2);

            // Both blocked: IP should NOT be in listenable set
            let listenable = directory.listenable();
            assert!(
                !listenable.contains(&shared_ip),
                "IP should not be listenable when all peers are blocked"
            );
        });
    }

    #[test]
    fn test_unblock_expired() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let block_duration = Duration::from_secs(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1235);

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );

            // Block the peer
            directory.block(&pk_1);

            // Verify peer is blocked and not listenable
            assert!(
                !directory.listenable().contains(&addr_1.ip()),
                "Blocked peer should not be listenable"
            );

            // Verify peer is blocked
            assert_eq!(directory.blocked(), 1, "Should have one blocked peer");

            // Get first expiry time
            let first_expiry = directory
                .blocked
                .get(&pk_1)
                .expect("peer should be blocked");

            // unblock_expired should return false before expiry
            assert!(
                !directory.unblock_expired(),
                "No peers should be unblocked before expiry"
            );

            // Advance time past block duration
            context.sleep(block_duration + Duration::from_secs(1)).await;

            // Now unblock_expired should unblock the peer
            assert!(directory.unblock_expired(), "Should have unblocked a peer");

            // Verify peer is now listenable
            assert!(
                directory.listenable().contains(&addr_1.ip()),
                "Unblocked peer should be listenable"
            );

            // Verify no more blocked peers
            assert_eq!(directory.blocked(), 0, "No more blocked peers");

            // Re-block the peer and verify expiry time increased
            directory.block(&pk_1);
            assert_eq!(directory.blocked(), 1, "Should have one blocked peer again");

            let second_expiry = directory
                .blocked
                .get(&pk_1)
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
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let block_duration = Duration::from_secs(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(1), // Only keep 1 set so we can evict peers
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1235);
        let pk_2 = ed25519::PrivateKey::from_seed(2).public_key();
        let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1236);

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            // Initially no blocked peers
            assert!(
                directory.metrics.blocked.get_by(&pk_1).is_none(),
                "pk_1 should not be blocked initially"
            );

            // Add pk_1 and block it
            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );
            directory.block(&pk_1);
            assert!(directory.blocked.contains(&pk_1));
            assert!(
                directory.metrics.blocked.get_by(&pk_1).is_some(),
                "pk_1 should be marked blocked"
            );

            // Add a new set that evicts pk_1 (max_sets=1)
            // The blocked metric should remain since the block persists
            directory.track(
                1,
                primary([(pk_2.clone(), addr(addr_2))].try_into().unwrap()),
            );
            assert!(
                !directory.peers.contains_key(&pk_1),
                "pk_1 should be removed"
            );
            assert!(
                directory.metrics.blocked.get_by(&pk_1).is_some(),
                "blocked metric should persist after peer removal"
            );

            // Re-add pk_1 - should still be blocked because block persists
            directory.track(
                2,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );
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
            assert!(directory.unblock_expired());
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
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let block_duration = Duration::from_secs(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1235);
        let pk_2 = ed25519::PrivateKey::from_seed(2).public_key();
        let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1236);
        let pk_3 = ed25519::PrivateKey::from_seed(3).public_key();
        let addr_3 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1237);

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            // Add all peers
            directory.track(
                0,
                primary(
                    [
                        (pk_1.clone(), addr(addr_1)),
                        (pk_2.clone(), addr(addr_2)),
                        (pk_3.clone(), addr(addr_3)),
                    ]
                    .try_into()
                    .unwrap(),
                ),
            );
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
            assert!(directory.unblock_expired());
            assert!(directory.metrics.blocked.get_by(&pk_1).is_none());
            assert!(directory.metrics.blocked.get_by(&pk_2).is_none());
            assert!(directory.metrics.blocked.get_by(&pk_3).is_none());
            assert_eq!(directory.blocked(), 0);
        });
    }

    #[test]
    fn test_block_myself_no_panic_on_expiry() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let block_duration = Duration::from_secs(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        runtime.start(|context| async move {
            let mut directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                my_pk.clone(),
                config,
                new_releaser(context.child("releaser")),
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

            // unblock_expired should not panic and return false
            assert!(!directory.unblock_expired(), "No peers should be unblocked");
        });
    }

    #[test]
    fn test_block_nonexistent_peer_then_add_to_set() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let unknown_pk = ed25519::PrivateKey::from_seed(99).public_key();
        let unknown_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        let block_duration = Duration::from_secs(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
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
            directory.track(
                0,
                primary(
                    [(unknown_pk.clone(), addr(unknown_addr))]
                        .try_into()
                        .unwrap(),
                ),
            );

            // Peer should now be in peers and blocked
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
    fn test_block_peer_multiple_times() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let unknown_pk = ed25519::PrivateKey::from_seed(99).public_key();
        let registered_pk = ed25519::PrivateKey::from_seed(50).public_key();
        let registered_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5050);
        let block_duration = Duration::from_secs(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            // Register a peer
            directory.track(
                0,
                primary(
                    [(registered_pk.clone(), addr(registered_addr))]
                        .try_into()
                        .unwrap(),
                ),
            );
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
    fn test_blocked_peer_not_dialable() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);
        let block_duration = Duration::from_secs(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            // Add peer to a set
            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );

            // Peer should be dialable before blocking
            assert!(
                directory.dialable().peers.contains(&pk_1),
                "Peer should be dialable before blocking"
            );

            // Block the peer
            directory.block(&pk_1);

            // Peer should NOT be dialable while blocked
            assert!(
                !directory.dialable().peers.contains(&pk_1),
                "Blocked peer should not be dialable"
            );

            // Advance time and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Peer should be dialable again after unblock
            assert!(
                directory.dialable().peers.contains(&pk_1),
                "Peer should be dialable after unblock"
            );
        });
    }

    #[test]
    fn test_reservation_rate_limits_redial() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);
        let cooldown = Duration::from_secs(1);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: cooldown,
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );
            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );

            // First reservation succeeds.
            let reservation = directory.dial(&pk_1).expect("first dial should succeed");

            // Release the reservation.
            let id = reservation.0.id();
            drop(reservation);
            directory.release(super::Metadata::Dialer(pk_1.clone()), id);

            // Immediate re-dial is rate-limited.
            assert!(
                directory.dial(&pk_1).is_none(),
                "should be rate-limited immediately after release"
            );
            assert!(
                !directory.dialable().peers.contains(&pk_1),
                "should not appear in dialable list during rate-limit window"
            );

            // After the jitter window (up to 2x interval), peer becomes dialable again.
            context.sleep(cooldown * 2).await;
            assert!(directory.dialable().peers.contains(&pk_1));
            let (_reservation, ingress, _) = directory
                .dial(&pk_1)
                .expect("should succeed after interval");
            assert_eq!(ingress, Ingress::Socket(addr_1));
        });
    }

    #[test]
    fn test_dialable_next_query_at_reflects_rate_limit() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);
        let cooldown = Duration::from_secs(1);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: cooldown,
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );
            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );

            // Reserve and release.
            let reservation = directory.dial(&pk_1).expect("first dial should succeed");
            let reserved_at = context.current();
            let id = reservation.0.id();
            drop(reservation);
            directory.release(super::Metadata::Dialer(pk_1.clone()), id);

            // next_query_at reflects the jittered next_dial_at (between 1x and 2x interval).
            let interval = cooldown;
            let dialable = directory.dialable();
            assert!(!dialable.peers.contains(&pk_1));
            let nqa = dialable.next_query_at.unwrap();
            assert!(nqa >= reserved_at + interval);
            assert!(nqa <= reserved_at + interval * 2);
        });
    }

    #[test]
    fn test_dialable_empty() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let cooldown = Duration::from_millis(200);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: cooldown,
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        runtime.start(|context| async move {
            let directory = Directory::<_, _, ()>::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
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
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1234);
        let cooldown = Duration::from_millis(200);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: cooldown,
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(3600),
        };

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );
            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );

            // Block the only peer. No peers are immediately dialable, but
            // next_query_at should point to the blocked peer's unblock time
            // so the dialer knows when to re-check.
            directory.block(&pk_1);
            let dialable = directory.dialable();
            assert!(dialable.peers.is_empty());
            assert_eq!(
                dialable.next_query_at,
                Some(context.current() + Duration::from_secs(3600))
            );
        });
    }

    #[test]
    fn test_dialable_expired_block_without_unblock() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1234);
        let block_duration = Duration::from_secs(1);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(200),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );
            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );

            directory.block(&pk_1);
            assert!(directory.dialable().peers.is_empty());

            // Advance past the block expiry but do NOT call unblock_expired().
            context.sleep(block_duration + Duration::from_secs(1)).await;

            // The peer should still be dialable despite the stale block entry.
            let dialable = directory.dialable();
            assert!(
                dialable.peers.contains(&pk_1),
                "expired block should not prevent dialing"
            );
            assert_eq!(
                dialable.next_query_at, None,
                "expired block should not contribute a stale hint"
            );

            // Reservation should also succeed.
            directory
                .dial(&pk_1)
                .expect("expired block should not prevent reservation");
        });
    }

    #[test]
    fn test_reblock_after_expired_block_without_unblock() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1234);
        let block_duration = Duration::from_secs(1);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(200),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );
            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );

            directory.block(&pk_1);
            assert!(directory.dialable().peers.is_empty());

            // Advance past expiry without calling unblock_expired().
            context.sleep(block_duration + Duration::from_secs(1)).await;

            // Re-block should succeed despite stale entry.
            directory.block(&pk_1);
            assert!(
                directory.dialable().peers.is_empty(),
                "re-blocked peer should not be dialable"
            );
            assert!(
                directory.dial(&pk_1).is_none(),
                "re-blocked peer should not be reservable"
            );
        });
    }

    #[test]
    fn test_blocked_peer_not_acceptable() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);
        let block_duration = Duration::from_secs(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: true, // Bypass IP check to simplify test
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            // Add peer to a set
            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );

            // Peer should be acceptable before blocking
            assert!(
                !directory.acceptable(&pk_1, addr_1.ip()).peer().is_empty(),
                "Peer should be acceptable before blocking"
            );

            // Block the peer
            directory.block(&pk_1);

            // Peer should NOT be acceptable while blocked
            assert!(
                directory.acceptable(&pk_1, addr_1.ip()).peer().is_empty(),
                "Blocked peer should not be acceptable"
            );

            // Advance time and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Peer should be acceptable again after unblock
            assert!(
                !directory.acceptable(&pk_1, addr_1.ip()).peer().is_empty(),
                "Peer should be acceptable after unblock"
            );
        });
    }

    #[test]
    fn test_blocked_peer_not_listenable() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);
        let block_duration = Duration::from_secs(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            // Add peer to a set
            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );

            // Peer's IP should be listenable before blocking
            assert!(
                directory.listenable().contains(&addr_1.ip()),
                "Peer's IP should be listenable before blocking"
            );

            // Block the peer
            directory.block(&pk_1);

            // Peer's IP should NOT be listenable while blocked
            assert!(
                !directory.listenable().contains(&addr_1.ip()),
                "Blocked peer's IP should not be listenable"
            );

            // Advance time and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Peer's IP should be listenable again after unblock
            assert!(
                directory.listenable().contains(&addr_1.ip()),
                "Peer's IP should be listenable after unblock"
            );
        });
    }

    #[test]
    fn test_blocked_peer_not_eligible() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);
        let block_duration = Duration::from_secs(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            // Add peer to a set
            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );

            // Peer should be eligible before blocking
            assert!(
                directory.eligible(&pk_1),
                "Peer should be eligible before blocking"
            );

            // Block the peer
            directory.block(&pk_1);

            // Peer should NOT be eligible while blocked
            assert!(
                !directory.eligible(&pk_1),
                "Blocked peer should not be eligible"
            );

            // Advance time and unblock
            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            // Peer should be eligible again after unblock
            assert!(
                directory.eligible(&pk_1),
                "Peer should be eligible after unblock"
            );
        });
    }

    #[test]
    fn test_overwrite_basic() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);
        let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1236);

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);

            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );

            assert_eq!(
                directory.peers.get(&pk_1).unwrap().ingress(),
                Some(Ingress::Socket(addr_1))
            );

            let success = directory.overwrite(&pk_1, addr(addr_2));
            assert!(success);
            assert_eq!(
                directory.peers.get(&pk_1).unwrap().ingress(),
                Some(Ingress::Socket(addr_2))
            );
        });
    }

    #[test]
    fn test_overwrite_untracked_peer() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory =
                Directory::<_, _, ()>::init(context, my_pk, config, releaser, |_, _| true);

            let success = directory.overwrite(&pk_1, addr(addr_1));
            assert!(!success);
        });
    }

    #[test]
    fn test_overwrite_peer_not_in_set() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(1),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);
        let pk_2 = ed25519::PrivateKey::from_seed(2).public_key();
        let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1236);
        let addr_3 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10)), 1237);

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);

            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );
            directory.track(
                1,
                primary([(pk_2.clone(), addr(addr_2))].try_into().unwrap()),
            );

            let success = directory.overwrite(&pk_1, addr(addr_3));
            assert!(!success);
        });
    }

    #[test]
    fn test_overwrite_blocked_peer() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let block_duration = Duration::from_secs(100);
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration,
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);
        let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1236);

        runtime.start(|context| async move {
            let mut directory = Directory::init(
                context.child("directory"),
                my_pk,
                config,
                new_releaser(context.child("releaser")),
                |_, _| true,
            );

            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );
            directory.block(&pk_1);

            let success = directory.overwrite(&pk_1, addr(addr_2));
            assert!(success);
            assert_eq!(
                directory.peers.get(&pk_1).unwrap().ingress(),
                Some(Ingress::Socket(addr_2))
            );

            context.sleep(block_duration + Duration::from_secs(1)).await;
            directory.unblock_expired();

            assert_eq!(
                directory.peers.get(&pk_1).unwrap().ingress(),
                Some(Ingress::Socket(addr_2))
            );
            assert!(directory.dialable().peers.contains(&pk_1));
        });
    }

    #[test]
    fn test_overwrite_myself() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory =
                Directory::<_, _, ()>::init(context, my_pk.clone(), config, releaser, |_, _| true);

            let success = directory.overwrite(&my_pk, addr(addr_1));
            assert!(!success);
        });
    }

    #[test]
    fn test_overwrite_same_address() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk_1 = ed25519::PrivateKey::from_seed(1).public_key();
        let addr_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 1235);

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);

            directory.track(
                0,
                primary([(pk_1.clone(), addr(addr_1))].try_into().unwrap()),
            );

            // First update with different address should succeed
            let addr_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1236);
            assert!(directory.overwrite(&pk_1, addr(addr_2)));

            // Update with same address should return false (no change)
            assert!(!directory.overwrite(&pk_1, addr(addr_2)));

            // Update with different address should succeed again
            let addr_3 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 10, 10)), 1237);
            assert!(directory.overwrite(&pk_1, addr(addr_3)));
        });
    }

    #[test]
    fn test_dial_rejects_dns_ingress_when_disabled_after_address_change() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: false,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };

        let pk = ed25519::PrivateKey::from_seed(1).public_key();
        let socket = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 8080);
        let dns = Address::Asymmetric {
            ingress: Ingress::Dns {
                host: hostname!("node.example.com"),
                port: 8080,
            },
            egress: socket,
        };

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);
            directory.track(0, primary([(pk.clone(), addr(socket))].try_into().unwrap()));

            // The dialer queues peers from a dialable snapshot and reserves them later.
            assert_eq!(directory.dialable().peers, vec![pk.clone()]);

            // The application switches the peer to a DNS ingress before the reservation.
            assert!(directory.overwrite(&pk, dns));
            assert!(directory.dialable().peers.is_empty());

            // A reservation must not hand the dialer an ingress that DNS policy forbids.
            let dialed = directory.dial(&pk).map(|(_, ingress, _)| ingress);
            assert_eq!(dialed, None, "dial returned a disallowed DNS ingress");
        });
    }

    #[test]
    fn test_block_with_unbounded_duration_does_not_panic() {
        let runtime = deterministic::Runner::default();
        let my_pk = ed25519::PrivateKey::from_seed(0).public_key();
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: NZUsize!(3),
            peer_connection_cooldown: Duration::from_millis(100),
            handshake_interval: Duration::ZERO,
            block_duration: Duration::MAX,
        };

        let pk = ed25519::PrivateKey::from_seed(1).public_key();
        let socket = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 8080);

        runtime.start(|context| async move {
            let releaser = new_releaser(context.child("releaser"));
            let mut directory = Directory::init(context, my_pk, config, releaser, |_, _| true);
            directory.track(0, primary([(pk.clone(), addr(socket))].try_into().unwrap()));

            // An effectively permanent block must not overflow the expiry time.
            assert!(directory.block(&pk));
            assert!(!directory.eligible(&pk));
        });
    }

    /// Cooldown of the directories of [suited_directory].
    const SUITED_COOLDOWN: Duration = Duration::from_millis(100);

    /// Returns the directory of the local node at seed 0 with `u8` suites that all pair, which
    /// tracks `max_sets` peer sets.
    fn suited_directory(
        context: &deterministic::Context,
        max_sets: usize,
    ) -> Directory<deterministic::Context, ed25519::PublicKey, u8> {
        let config = super::Config {
            allow_private_ips: true,
            allow_dns: true,
            bypass_ip_check: false,
            max_sets: std::num::NonZeroUsize::new(max_sets).unwrap(),
            peer_connection_cooldown: SUITED_COOLDOWN,
            handshake_interval: Duration::ZERO,
            block_duration: Duration::from_secs(100),
        };
        Directory::init(
            context.child("directory"),
            ed25519::PrivateKey::from_seed(0).public_key(),
            config,
            new_releaser(context.child("releaser")),
            |_, _| true,
        )
    }

    /// The peer of [suited_directory] tests and its address.
    fn suited_peer() -> (ed25519::PublicKey, SocketAddr) {
        (
            ed25519::PrivateKey::from_seed(1).public_key(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1235),
        )
    }

    /// Returns a peer set that registers the local node under `own` and the peer under
    /// `suite`, each if given.
    fn pairing(
        own: Option<u8>,
        suite: Option<u8>,
    ) -> TrackedPeers<Map<ed25519::PublicKey, (Address, u8)>> {
        let (peer, socket) = suited_peer();
        let local = (
            ed25519::PrivateKey::from_seed(0).public_key(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234),
        );
        let members: Vec<_> = [(local, own), ((peer, socket), suite)]
            .into_iter()
            .filter_map(|((key, socket), suite)| suite.map(|suite| (key, (addr(socket), suite))))
            .collect();
        TrackedPeers::from(Map::try_from(members).unwrap())
    }

    /// Connects the peer of [suited_directory] as the listener under own suite `own` and peer
    /// suite `suite`, and returns the reservation.
    fn listened(
        directory: &mut Directory<deterministic::Context, ed25519::PublicKey, u8>,
        own: u8,
        suite: u8,
    ) -> super::Reservation<ed25519::PublicKey, u8> {
        let (peer, socket) = suited_peer();
        let pair = Pair {
            own: Some(own),
            peer: suite,
        };
        let reservation = directory
            .accept(&peer, socket.ip(), pair)
            .expect("peer must reserve");
        assert_ne!(
            directory.connect(&peer, own),
            super::ConnectResult::Rejected
        );
        reservation
    }

    /// Checks that evicting the set that registered only the own suite of a link closes nothing,
    /// and that a link whose own suite no tracked set registers is never dialed again, whatever
    /// own suite it runs under. The last own suite a set registered only chooses a dial's key.
    #[test]
    fn test_own_suite_eviction_closes_nothing_and_leaves_nothing_to_dial() {
        deterministic::Runner::default().start(|context| async move {
            let mut directory = suited_directory(&context, 2);
            let (peer, _) = suited_peer();

            // Set 0 names both under suite 1 and set 1 names the peer alone. Link under (1, 1).
            directory.track(0, pairing(Some(1), Some(1))).unwrap();
            directory.track(1, pairing(None, Some(1))).unwrap();
            let _link = listened(&mut directory, 1, 1);
            assert!(directory.dialable().peers.is_empty());

            // Set 2 evicts set 0, the only one that registered the own suite. Nothing closes and
            // the peer is not dialable.
            let killed = directory.track(2, pairing(None, Some(1))).unwrap();
            assert!(killed.is_empty());
            assert!(!directory.teardown(&peer).any());
            assert!(directory.dialable().peers.is_empty());
            assert!(directory.dial(&peer).is_none());

            // A link under another own key ranks the same: nothing is ahead of it.
            let mut directory = suited_directory(&context, 2);
            directory.track(0, pairing(None, Some(1))).unwrap();
            let _link = listened(&mut directory, 7, 1);
            context.sleep(SUITED_COOLDOWN * 2).await;
            assert!(directory.dialable().peers.is_empty());
            assert!(
                directory
                    .acceptable(&peer, suited_peer().1.ip())
                    .pairs
                    .is_empty()
            );
        });
    }

    /// Checks that a claim changes nothing: a failed dial moves the next dial to the older pair
    /// although claims of the peer arrived before it and while it was reserved, from the peer's
    /// address and from another. The same dials without claims see the same pairs, the same
    /// dialable peers and the same metrics. A claim from another address admits nothing.
    #[test]
    fn test_claims_change_nothing() {
        let run = |claims: bool| {
            deterministic::Runner::default().start(|context| async move {
                let mut directory = suited_directory(&context, 4);
                let (peer, socket) = suited_peer();
                let elsewhere = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
                directory.track(0, pairing(Some(1), Some(1))).unwrap();
                directory.track(1, pairing(Some(2), Some(2))).unwrap();

                // The peer claims from another address and from its own. Neither changes
                // anything, and only the claim from its own address may admit a pair.
                let claim =
                    |directory: &Directory<deterministic::Context, ed25519::PublicKey, u8>| {
                        if claims {
                            assert!(directory.acceptable(&peer, elsewhere).pairs.is_empty());
                            let _ = directory.acceptable(&peer, socket.ip());
                        }
                    };

                // A dial fails. Claims arrive before it and while it is reserved.
                let mut seen = Vec::new();
                claim(&directory);
                seen.push(format!("dialable {:?}", directory.dialable().peers));
                let (reservation, _, pair) = directory.dial(&peer).expect("peer must reserve");
                claim(&directory);
                seen.push(format!("dial {pair:?}"));
                assert!(directory.release(reservation.metadata().clone(), reservation.id()));
                context.sleep(SUITED_COOLDOWN * 2).await;

                // The next dial connects. A claim from the peer's address then admits the pair
                // ahead of it, and one from another address admits nothing.
                claim(&directory);
                let (reservation, _, pair) = directory.dial(&peer).expect("peer must reserve");
                seen.push(format!("dial {pair:?}"));
                claim(&directory);
                assert_eq!(directory.connect(&peer, 1), super::ConnectResult::Session);
                context.sleep(SUITED_COOLDOWN * 2).await;
                claim(&directory);
                assert_eq!(
                    directory.acceptable(&peer, socket.ip()).pairs,
                    [(2, Some(2))]
                );
                assert!(directory.acceptable(&peer, elsewhere).pairs.is_empty());
                seen.push(format!("dialable {:?}", directory.dialable().peers));
                drop(reservation);
                (seen, context.encode())
            })
        };
        let (quiet, quiet_metrics) = run(false);
        let (claimed, claimed_metrics) = run(true);
        assert_eq!(quiet, claimed);
        assert_eq!(quiet_metrics, claimed_metrics);

        // The failed dial moved the next one to the older pair, and the connection under it
        // leaves the preferred pair to dial as its replacement.
        let (peer, _) = suited_peer();
        let dial = |own: u8, suite: u8| {
            format!(
                "dial {:?}",
                Pair {
                    own: Some(own),
                    peer: suite
                }
            )
        };
        let dialable = format!("dialable {:?}", vec![peer]);
        assert_eq!(quiet, [dialable.clone(), dial(2, 2), dial(1, 1), dialable]);
    }

    /// Checks that a registration that changes the dial order returns the next dial to the
    /// preferred pair, also when a second registration before that dial changes the order back.
    ///
    /// ```text
    ///   sets 0, 1     candidates (2, 2) (1, 1)     the dial of (2, 2) fails
    ///   set 2         candidates (1, 1) (2, 2)
    ///   set 3         candidates (2, 2) (1, 1)     the next dial is (2, 2)
    /// ```
    #[test]
    fn test_dial_order_restarts_although_a_second_registration_restores_it() {
        deterministic::Runner::default().start(|context| async move {
            let mut directory = suited_directory(&context, 4);
            let (peer, _) = suited_peer();
            let newer = Pair {
                own: Some(2),
                peer: 2,
            };
            directory.track(0, pairing(Some(1), Some(1))).unwrap();
            directory.track(1, pairing(Some(2), Some(2))).unwrap();

            // The dial of the preferred pair fails, so the older pair is next.
            let (failed, _, pair) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(pair, newer);
            assert!(directory.release(failed.metadata().clone(), failed.id()));

            // Two sets arrive during the cooldown. The first prefers the older pair and the
            // second the newer one again.
            directory.track(2, pairing(Some(1), Some(1))).unwrap();
            directory.track(3, pairing(Some(2), Some(2))).unwrap();
            context.sleep(SUITED_COOLDOWN * 2).await;
            let (_reservation, _, pair) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(pair, newer);
        });
    }

    /// Checks that a peer with several pairs to dial may be dialed again once the handshake
    /// interval has passed, and a peer with one pair once its cooldown has. The cooldown is
    /// 100ms with a jitter of up to 100ms, and the handshake interval is 1000ms.
    ///
    /// ```text
    ///   tracked sets     pairs to dial     next dial after a failed dial
    ///   0                (1, 1)            100ms to 200ms
    ///   0, 1             (2, 2) (1, 1)     1000ms to 1100ms
    /// ```
    #[rstest]
    #[case::one_pair(1, 100)]
    #[case::two_pairs(2, 1000)]
    fn test_peer_with_several_pairs_is_dialed_at_the_handshake_interval(
        #[case] sets: u8,
        #[case] earliest: u64,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let mut directory = suited_directory(&context, 2);
            directory.handshake_interval = Duration::from_millis(1000);
            let (peer, _) = suited_peer();
            for set in 1..=sets {
                let index = u64::from(set) - 1;
                directory
                    .track(index, pairing(Some(set), Some(set)))
                    .unwrap();
            }

            // A dial of the peer fails.
            let start = context.current();
            let (failed, _, _) = directory.dial(&peer).expect("peer must reserve");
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
    ///   0                (1, 1)            100ms to 200ms: at once when the dial fails
    ///   0, 1             (2, 2) (1, 1)     1400ms to 1500ms
    /// ```
    #[rstest]
    #[case::one_pair(1)]
    #[case::two_pairs(2)]
    fn test_peer_with_several_pairs_waits_from_the_end_of_its_failed_dial(#[case] sets: u8) {
        deterministic::Runner::default().start(|context| async move {
            let mut directory = suited_directory(&context, 2);
            directory.handshake_interval = Duration::from_millis(1000);
            let (peer, _) = suited_peer();
            for set in 1..=sets {
                let index = u64::from(set) - 1;
                directory
                    .track(index, pairing(Some(set), Some(set)))
                    .unwrap();
            }

            // A dial of the peer fails after 400ms.
            let start = context.current();
            let (failed, _, _) = directory.dial(&peer).expect("peer must reserve");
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
            let mut directory = suited_directory(&context, 2);
            directory.handshake_interval = Duration::from_millis(1000);
            let (peer, _) = suited_peer();
            directory.track(0, pairing(Some(1), Some(1))).unwrap();
            directory.track(1, pairing(Some(2), Some(2))).unwrap();

            // The dial of the newer pair connects, and the connection closes after 400ms.
            let (failed, _, _) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(directory.connect(&peer, 2), super::ConnectResult::Session);
            context.sleep(Duration::from_millis(400)).await;
            assert!(directory.release(failed.metadata().clone(), failed.id()));
            assert_eq!(directory.dialable().peers, vec![peer]);
        });
    }

    /// Checks that a dial made from a listing that is no longer current waits for the
    /// handshake interval too, reserves nothing and leaves the next pair in place. The
    /// cooldown is 100ms and the handshake interval is 1000ms. The peer has a link under
    /// (1, 1) when the dial of (2, 2) fails:
    ///
    /// ```text
    ///   0 ms       the dial of (2, 2) fails          one pair is ahead of the link
    ///   250 ms     the peer is listed                its cooldown has passed
    ///   300 ms     the link closes                   two pairs to dial, (1, 1) is next
    ///   500 ms     a dial from that listing waits    (1, 1) is still next
    ///   1200 ms    the dial of (1, 1) is made
    /// ```
    #[test]
    fn test_dial_from_an_old_listing_waits_for_the_handshake_interval() {
        deterministic::Runner::default().start(|context| async move {
            let mut directory = suited_directory(&context, 2);
            directory.handshake_interval = Duration::from_millis(1000);
            let (peer, _) = suited_peer();
            directory.track(0, pairing(Some(1), Some(1))).unwrap();
            directory.track(1, pairing(Some(2), Some(2))).unwrap();

            // The peer links under the older pair, and the dial of the newer pair fails.
            let link = listened(&mut directory, 1, 1);
            context.sleep(Duration::from_millis(100)).await;
            let (failed, _, _) = directory.dial(&peer).expect("peer must reserve");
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
            let (_dial, _, pair) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(
                pair,
                Pair {
                    own: Some(1),
                    peer: 1
                }
            );
        });
    }

    /// Checks that a peer with several pairs that was never dialed is listed and dialed at
    /// once, at the first instant of the clock. The handshake interval is 1000ms.
    #[test]
    fn test_peer_never_dialed_is_dialed_at_once() {
        deterministic::Runner::default().start(|context| async move {
            let mut directory = suited_directory(&context, 2);
            directory.handshake_interval = Duration::from_millis(1000);
            let (peer, _) = suited_peer();
            directory.track(0, pairing(Some(1), Some(1))).unwrap();
            directory.track(1, pairing(Some(2), Some(2))).unwrap();
            assert_eq!(directory.dialable().peers, vec![peer.clone()]);
            assert!(directory.dial(&peer).is_some());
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
            let config = super::Config {
                allow_private_ips: true,
                allow_dns: true,
                bypass_ip_check: false,
                max_sets: std::num::NonZeroUsize::new(3).unwrap(),
                peer_connection_cooldown: SUITED_COOLDOWN,
                handshake_interval: Duration::ZERO,
                block_duration: Duration::from_secs(100),
            };
            let mut directory: Directory<_, _, u8> = Directory::init(
                context.child("directory"),
                ed25519::PrivateKey::from_seed(0).public_key(),
                config,
                new_releaser(context.child("releaser")),
                |own, peer| own / 10 == peer / 10,
            );
            let (peer, _) = suited_peer();
            directory.track(0, pairing(Some(11), None)).unwrap();
            directory.track(1, pairing(Some(21), Some(22))).unwrap();
            directory.track(2, pairing(None, Some(12))).unwrap();

            // The dial of the preferred pair fails, so the pair of set 1 is next.
            let (failed, _, pair) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(
                pair,
                Pair {
                    own: Some(11),
                    peer: 12
                }
            );
            assert!(directory.release(failed.metadata().clone(), failed.id()));

            // Set 3 names neither end and evicts set 0.
            let other = (
                ed25519::PrivateKey::from_seed(2).public_key(),
                (
                    addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1236)),
                    31,
                ),
            );
            directory
                .track(3, TrackedPeers::from(Map::try_from([other]).unwrap()))
                .unwrap();
            context.sleep(SUITED_COOLDOWN * 2).await;
            let (_reservation, _, pair) = directory.dial(&peer).expect("peer must reserve");
            assert_eq!(
                pair,
                Pair {
                    own: Some(21),
                    peer: 22
                }
            );
        });
    }

    /// Checks what a node that no tracked set names admits from a peer that is one set behind.
    /// The link runs under the oldest suite of the peer. The peer dials under its middle suite,
    /// which is ahead of the link, and is admitted under any own key. Once the link runs under
    /// the middle suite, the oldest suite cannot replace it.
    ///
    /// ```text
    ///   suites of the peer   12   11   10     sets 2, 1, 0. No set names the local node
    ///   link (7, 10)         admits 12 and 11 under any own key
    ///   link (7, 11)         admits 12
    /// ```
    #[test]
    fn test_node_no_set_names_admits_an_intermediate_peer_suite() {
        deterministic::Runner::default().start(|context| async move {
            let mut directory = suited_directory(&context, 3);
            let (peer, socket) = suited_peer();
            let under = |suite: u8| Pair {
                own: Some(7),
                peer: suite,
            };

            // The peer connects under its oldest suite. Two newer sets follow.
            directory.track(0, pairing(None, Some(10))).unwrap();
            let old = listened(&mut directory, 7, 10);
            directory.track(1, pairing(None, Some(11))).unwrap();
            directory.track(2, pairing(None, Some(12))).unwrap();
            context.sleep(SUITED_COOLDOWN * 2).await;

            // The peer has learned set 1 only and dials under suite 11.
            let decision = directory.acceptable(&peer, socket.ip());
            assert_eq!(decision.pairs, [(12, None), (11, None)]);
            let _replacement = directory
                .listen(&peer, socket.ip(), under(11), &decision)
                .expect("the suite ahead of the link must reserve");
            assert_eq!(
                directory.connect(&peer, 7),
                super::ConnectResult::Replacement
            );
            assert!(directory.release(old.metadata().clone(), old.id()));
            context.sleep(SUITED_COOLDOWN * 2).await;

            // Only the newest suite is ahead of the link now. The oldest cannot replace it.
            let decision = directory.acceptable(&peer, socket.ip());
            assert_eq!(decision.pairs, [(12, None)]);
            assert!(
                directory
                    .listen(&peer, socket.ip(), under(10), &decision)
                    .is_none()
            );
        });
    }

    /// Checks that the decision of a claim belongs to its handshake. The listener admitted a
    /// replacement of the link, then a set ranks the link ahead again and a second claim with
    /// the same name admits nothing. The handshake of the second claim is refused, and the one of
    /// the first is reserved and connects as the replacement.
    #[test]
    fn test_second_claim_does_not_undo_an_admitted_replacement() {
        deterministic::Runner::default().start(|context| async move {
            let mut directory = suited_directory(&context, 4);
            let (peer, socket) = suited_peer();

            // Sets 0 and 1 rank (2, 2) ahead of the link under (1, 1). The first claim admits it.
            directory.track(0, pairing(Some(1), Some(1))).unwrap();
            let _link = listened(&mut directory, 1, 1);
            directory.track(1, pairing(Some(2), Some(2))).unwrap();
            context.sleep(SUITED_COOLDOWN * 2).await;
            let first = directory.acceptable(&peer, socket.ip());
            assert_eq!(first.pairs, [(2, Some(2))]);

            // Set 2 makes (1, 1) preferred again before the reservation. A second claim with the
            // same name admits nothing.
            directory.track(2, pairing(Some(1), Some(1))).unwrap();
            let second = directory.acceptable(&peer, socket.ip());
            assert!(second.pairs.is_empty());

            // Each handshake is reserved under its own decision.
            let pair = Pair {
                own: Some(2),
                peer: 2,
            };
            assert!(
                directory
                    .listen(&peer, socket.ip(), pair.clone(), &second)
                    .is_none()
            );
            let reservation = directory
                .listen(&peer, socket.ip(), pair, &first)
                .expect("the first handshake must reserve");
            assert_eq!(
                directory.slot(&peer, reservation.id()),
                Some(super::Slot::Replacement)
            );
            assert_eq!(
                directory.connect(&peer, 2),
                super::ConnectResult::Replacement
            );
        });
    }

    /// Checks a replacement the listener admitted after the peer's connection changed: refused
    /// if a dial under the same pair became the session, and reserved as the session if the old
    /// one closed and none took its place.
    #[test]
    fn test_admitted_replacement_depends_on_the_connection_it_replaces() {
        for reconnected in [true, false] {
            deterministic::Runner::default().start(|context| async move {
                let mut directory = suited_directory(&context, 4);
                let (peer, socket) = suited_peer();
                directory.track(0, pairing(Some(1), Some(1))).unwrap();
                let link = listened(&mut directory, 1, 1);
                directory.track(1, pairing(Some(2), Some(2))).unwrap();
                context.sleep(SUITED_COOLDOWN * 2).await;
                let decision = directory.acceptable(&peer, socket.ip());
                assert_eq!(decision.pairs, [(2, Some(2))]);

                // The link closes, and a dial under (2, 2) may take its place.
                assert!(directory.release(link.metadata().clone(), link.id()));
                context.sleep(SUITED_COOLDOWN * 2).await;
                let _session = reconnected.then(|| {
                    let (session, _, pair) = directory.dial(&peer).expect("peer must reserve");
                    assert_eq!((pair.own, pair.peer), (Some(2), 2));
                    assert_eq!(directory.connect(&peer, 2), super::ConnectResult::Session);
                    session
                });
                context.sleep(SUITED_COOLDOWN * 2).await;

                // The admitted handshake reserves the peer only if no session replaced the link.
                let pair = Pair {
                    own: Some(2),
                    peer: 2,
                };
                let reservation = directory.listen(&peer, socket.ip(), pair, &decision);
                assert_eq!(reservation.is_none(), reconnected);
                if let Some(reservation) = reservation {
                    assert_eq!(
                        directory.slot(&peer, reservation.id()),
                        Some(super::Slot::Session)
                    );
                }
            });
        }
    }
}
