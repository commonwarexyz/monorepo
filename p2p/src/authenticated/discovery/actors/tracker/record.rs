use crate::{
    Ingress,
    authenticated::{
        dialing::{
            ConnectResult, Decision, DialStatus, Dialing, Local, Pair, ReserveResult, Slot, Status,
            Teardown,
        },
        discovery::types::Signed,
    },
};
use commonware_runtime::Clock;
use commonware_utils::Array;
use rand_core::Rng;
use std::time::{Duration, SystemTime};
use tracing::trace;

/// Represents information known about a peer's address.
#[derive(Clone, Debug)]
pub enum Address<N: Array> {
    /// Peer address is not yet known.
    /// Can be upgraded to `Discovered`.
    Unknown,

    /// Peer is the local node.
    Myself,

    /// Address is provided during initialization.
    /// Can be upgraded to `Discovered`.
    Bootstrapper(Ingress),

    /// Discovered this peer's address from other peers.
    ///
    /// Holds the record the peer is dialed at: the newest one held under a suite the peer is
    /// accepted under ([Record::redial]). The `usize` indicates the number of times dialing
    /// this record has failed.
    Discovered(Signed<N>, usize),
}

/// Represents a record of a peer's address and associated information.
#[derive(Clone, Debug)]
pub struct Record<N: Array, S> {
    /// Address state of the peer.
    address: Address<N>,

    /// The newest record verified under each suite the peer is accepted under, at most one per
    /// suite. A record is shared only for a set that registers its suite. While no tracked set
    /// names the peer its records are kept and not used ([Self::refresh]).
    records: Vec<(S, Signed<N>)>,

    /// Suite each tracked peer set registers for the peer, oldest set first.
    suites: Vec<(u64, S)>,

    /// Suite of a bootstrapper while no tracked peer set names it: the suite of the latest set
    /// that named it, or its configured suite if no set has named it yet. It never goes back to
    /// the configured suite. A connection under a suite the bootstrapper no longer has stays
    /// until its replacement is installed ([Self::refresh]).
    fallback: Option<S>,

    /// While a bootstrapper link survives eviction, ask its owner to refresh records
    /// older than this startup time. This has no effect on admission or dialing.
    refresh_before: u64,

    /// The connections with the peer and the order it is dialed in.
    dialing: Dialing<S>,

    /// Number of primary peer sets this peer is part of.
    primary_sets: usize,

    /// Number of secondary peer sets this peer is part of.
    secondary_sets: usize,

    /// If `true`, the record should persist even if the peer is not part of any peer sets.
    persistent: bool,
}

impl<N: Array, S: Clone + PartialEq> Record<N, S> {
    /// Create a new record with an unknown address.
    pub const fn unknown() -> Self {
        Self {
            address: Address::Unknown,
            suites: Vec::new(),
            fallback: None,
            refresh_before: 0,
            records: Vec::new(),
            dialing: Dialing::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: false,
        }
    }

    /// Create a new record for the local node.
    pub const fn myself() -> Self {
        Self {
            address: Address::Myself,
            suites: Vec::new(),
            fallback: None,
            refresh_before: 0,
            records: Vec::new(),
            dialing: Dialing::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: true,
        }
    }

    /// Create a new record with a bootstrapper address. The bootstrapper is reached under `suite`
    /// until a tracked peer set first names it. After that it keeps the suite of the latest set
    /// that named it, also once that set is evicted.
    pub fn bootstrapper(ingress: impl Into<Ingress>, suite: S) -> Self {
        Self {
            address: Address::Bootstrapper(ingress.into()),
            records: Vec::new(),
            suites: Vec::new(),
            fallback: Some(suite),
            refresh_before: 0,
            dialing: Dialing::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: true,
        }
    }

    /// A bootstrapper's greeting may arrive after its suite retires. Its signed startup
    /// time still tells us which records to refresh over this link.
    pub fn observe_start(&mut self, timestamp: u64, signed_by: impl Fn(&S) -> bool) {
        if self.fallback.is_some() && self.dialing.connected_suites().any(signed_by) {
            self.refresh_before = self.refresh_before.max(timestamp);
        }
    }

    /// Attempt to update the [Signed] record of a discovered peer with `info`, verified under
    /// `suite`.
    ///
    /// The record keeps `info` under `suite` if the peer is accepted under `suite` and `info`
    /// is strictly newer than the one held under `suite`. The peer is then dialed at the newest
    /// record held ([Self::redial]). Returns true if the update was successful.
    pub fn update(&mut self, suite: S, mut info: Signed<N>) -> bool {
        if matches!(self.address, Address::Myself) {
            return false;
        }
        if !self.accepts(&suite) {
            let peer = info.name();
            trace!(?peer, "peer discovery under a suite no longer accepted");
            return false;
        }

        // Ensure the new info is more recent than the one held under its suite.
        let held = self.records.iter_mut().find(|(held, _)| *held == suite);
        if let Some((_, prev)) = &held {
            let existing_ts = prev.timestamp();
            let incoming_ts = info.timestamp();
            if existing_ts >= incoming_ts {
                let peer = info.name();
                trace!(
                    ?peer,
                    ?existing_ts,
                    ?incoming_ts,
                    "peer discovery not updated"
                );
                return false;
            }
        }
        info.detach_signature();
        match held {
            Some((_, prev)) => *prev = info,
            None => self.records.push((suite, info)),
        }
        self.redial();
        true
    }

    /// Dials the peer at the newest record held for it. Records are held only under suites the
    /// peer is accepted under, so a record whose suite was evicted has no say:
    ///
    /// ```text
    ///   records held             dialed at
    ///   suite 1: Y, time 200     Y, the newest
    ///   suite 2: X, time 100
    ///
    ///   suite 2: X, time 100     X, once suite 1 is evicted
    ///
    ///   none                     the last address, until a record arrives
    /// ```
    ///
    /// Of records with the same timestamp, the one under the suite of the newest set is dialed.
    /// The count of failed dials restarts when the address changes or the record is newer than
    /// the one dialed before. It is kept otherwise.
    fn redial(&mut self) {
        let mut newest: Option<&Signed<N>> = None;
        for suite in self.suites() {
            let held = self.records.iter().find(|(held, _)| *held == suite);
            if let Some((_, info)) = held
                && newest.is_none_or(|newest| info.timestamp() > newest.timestamp())
            {
                newest = Some(info);
            }
        }
        let Some(newest) = newest else {
            return;
        };
        let fails = match &self.address {
            Address::Discovered(dialed, fails)
                if dialed.ingress() == newest.ingress()
                    && dialed.timestamp() >= newest.timestamp() =>
            {
                *fails
            }
            _ => 0,
        };
        self.address = Address::Discovered(newest.clone(), fails);
    }

    /// Increase the count of primary peer sets this peer is part of.
    pub const fn increment_primary(&mut self) {
        self.primary_sets = self.primary_sets.checked_add(1).unwrap();
    }

    /// Decrease the count of primary peer sets this peer is part of.
    pub const fn decrement_primary(&mut self) {
        self.primary_sets = self.primary_sets.checked_sub(1).unwrap();
    }

    /// Increase the count of secondary peer sets this peer is part of.
    pub const fn increment_secondary(&mut self) {
        self.secondary_sets = self.secondary_sets.checked_add(1).unwrap();
    }

    /// Decrease the count of secondary peer sets this peer is part of.
    pub const fn decrement_secondary(&mut self) {
        self.secondary_sets = self.secondary_sets.checked_sub(1).unwrap();
    }

    /// Record the suite that peer set `index` registers for the peer.
    ///
    /// Peer sets must be registered in increasing order of `index`. For a bootstrapper, `suite`
    /// also becomes the suite it is reached under once no tracked peer set names it. The suite
    /// it replaces admits no new connection once no tracked set registers it, and a connection
    /// under it stays open until its replacement is installed ([Self::refresh]).
    pub fn register(&mut self, index: u64, suite: S) {
        if let Some(fallback) = &mut self.fallback {
            *fallback = suite.clone();
        }
        self.suites.push((index, suite));
        self.refresh();
    }

    /// Forget the suite that peer set `index` registered for the peer.
    pub fn unregister(&mut self, index: u64) {
        self.suites.retain(|(registered, _)| *registered != index);
        self.refresh();
    }

    /// Mark a connected connection stale, and drop a record, if the peer is no longer accepted
    /// under its suite. The peer is then dialed at the newest record still held
    /// ([Self::redial]).
    ///
    /// A connected connection of a bootstrapper is never marked stale here: no set disconnects
    /// a bootstrapper. Its connection may run under a suite the bootstrapper no longer has,
    /// because a set replaced its configured suite or because the set of that suite was
    /// evicted. Such a suite admits no new connection ([Self::suites]) and its pair ranks
    /// behind every candidate. So the connection is replaced under the current suite as that of
    /// any other peer, and it closes once its replacement is installed:
    ///
    /// ```text
    ///   bootstrapper suite     connections        dialed
    ///   b0, configured         (a, b0)            nothing
    ///   b1, a set names it     (a, b0)            (a, b1). b0 admits no new connection
    ///   b1                     (a, b0) (a, b1)    the router installs (a, b1), (a, b0) closes
    ///   b1                     (a, b1)            nothing. b0 is forgotten
    /// ```
    ///
    /// A replacement that cannot connect yet leaves the old connection open, without a time
    /// bound.
    ///
    /// No record is dropped while the peer is accepted under no suite at all, which is while
    /// no tracked set names it. Its records are not used then: none is accepted, shared or
    /// dialed, and they go when the peer itself is deleted ([Self::deletable]). A peer kept
    /// through that gap by a connection or a reservation still holds them when a set names it
    /// again, so a record older than the one it held is refused:
    ///
    /// ```text
    ///   set 0, suite 1      record Y, time 200
    ///   no set              Y is kept, not used
    ///   set 1, suite 1      Y is held again: X with time 100 is refused
    ///   set 1, suite 2      Y is dropped, the address stays until a record under suite 2 arrives
    /// ```
    fn refresh(&mut self) {
        let accepted = self.suites();
        if self.fallback.is_none() {
            self.dialing.invalidate(|suite| accepted.contains(suite));
        }
        if !accepted.is_empty() {
            self.records.retain(|(suite, _)| accepted.contains(suite));
        }
        self.redial();
    }

    /// Returns whether the peer is accepted under `suite`, as [Self::suites] lists.
    fn accepts(&self, suite: &S) -> bool {
        if self.suites.is_empty() {
            return self.fallback.as_ref() == Some(suite);
        }
        self.suites
            .iter()
            .any(|(_, registered)| registered == suite)
    }

    /// Returns the suite each tracked peer set registers for the peer, with the set's index,
    /// oldest set first.
    pub fn registered(&self) -> &[(u64, S)] {
        &self.suites
    }

    /// Return the suite to dial the peer under first: the one its latest peer set registers, or
    /// the bootstrapper's suite ([Self::bootstrapper]) if no tracked peer set names it.
    pub fn suite(&self) -> Option<&S> {
        self.suites
            .last()
            .map(|(_, suite)| suite)
            .or(self.fallback.as_ref())
    }

    /// Return the suites to accept the peer under: each one a tracked peer set registers, from
    /// the latest set to the oldest, or the bootstrapper's suite ([Self::bootstrapper]) if no
    /// tracked peer set names it.
    pub fn suites(&self) -> Vec<S> {
        let mut suites = Vec::new();
        for (_, suite) in self.suites.iter().rev() {
            if !suites.contains(suite) {
                suites.push(suite.clone());
            }
        }
        if suites.is_empty() {
            suites.extend(self.fallback.clone());
        }
        suites
    }

    /// Returns the connection status of the peer.
    pub const fn status(&self) -> Status {
        self.dialing.status()
    }

    /// Return the pair to dial the peer under next ([Dialing::target]).
    pub fn target(&self, local: &Local<'_, S>) -> Option<Pair<S>> {
        self.dialing.target(&self.suites, self.suite(), local)
    }

    /// Return the pairs the peer may complete a handshake under at `now` ([Dialing::admitted]).
    #[cfg(test)]
    pub fn admitted(&self, now: SystemTime, local: &Local<'_, S>) -> Vec<(S, Option<S>)> {
        self.dialing
            .admitted(now, &self.suites(), &self.suites, self.suite(), local)
    }

    /// Return what the listener is told for the peer before it answers a handshake
    /// ([Dialing::decide]).
    pub fn decide(&self, now: SystemTime, local: &Local<'_, S>) -> Decision<S> {
        self.dialing
            .decide(now, &self.suites(), &self.suites, self.suite(), local)
    }

    /// Notes the candidates once a peer set is registered and the sets it evicts are gone
    /// ([Dialing::reorder]).
    pub fn reorder(&mut self, local: &Local<'_, S>) {
        let latest = self.suite().cloned();
        self.dialing.reorder(&self.suites, latest.as_ref(), local);
    }

    /// Returns `true` if a reservation must wait at `now` for its cooldown ([Dialing::cooling]).
    #[cfg(test)]
    pub fn cooling(&self, now: SystemTime) -> bool {
        self.dialing.cooling(now)
    }

    /// Whether this peer should be dialed outbound (primary or persistent peers).
    pub const fn is_outbound_target(&self) -> bool {
        self.primary_sets > 0 || self.persistent
    }

    /// Attempt to reserve a connection with the peer under `pair` for reservation `id`
    /// ([Dialing::reserve]). The local node is never reserved.
    pub fn reserve(
        &mut self,
        context: &mut (impl Rng + Clock),
        interval: Duration,
        id: u64,
        pair: Pair<S>,
        decision: Option<&Decision<S>>,
    ) -> ReserveResult {
        if matches!(self.address, Address::Myself) {
            return ReserveResult::Unavailable;
        }
        let accepted = self.suites();
        self.dialing
            .reserve(context, interval, id, pair, decision, &accepted)
    }

    /// Marks the reserved connection as connected under the own suite `own` its handshake used
    /// ([Dialing::connect]).
    ///
    /// Returns [ConnectResult::Rejected] if the peer is no longer accepted under the peer suite
    /// of the reservation ([Self::suites]).
    pub fn connect(&mut self, own: S) -> ConnectResult {
        let accepted = self.suites();
        self.dialing.connect(&accepted, own)
    }

    /// Releases reservation `id` ([Dialing::release]).
    pub fn release(&mut self, id: u64) -> bool {
        let released = self.dialing.release(id);
        if self.status() != Status::Active {
            self.refresh_before = 0;
        }
        released
    }

    /// Returns which connection reservation `id` holds ([Dialing::slot]).
    pub fn slot(&self, id: u64) -> Option<Slot> {
        self.dialing.slot(id)
    }

    /// Indicate that there was a dial failure for this peer using the given `ingress`, which is
    /// checked against the existing record to ensure that we correctly attribute the failure.
    pub fn dial_failure(&mut self, ingress: &Ingress) {
        if let Address::Discovered(info, fails) = &mut self.address
            && info.ingress() == ingress
        {
            *fails += 1;
        }
    }

    /// Indicate that a dial succeeded for this peer.
    ///
    /// Due to race conditions, it's possible that we connected using a socket that is now ejected
    /// from the record. However, in this case, the record would already have the `fails` set to 0,
    /// so we can avoid checking against the socket.
    pub const fn dial_success(&mut self) {
        if let Address::Discovered(_, fails) = &mut self.address {
            *fails = 0;
        }
    }

    /// Returns `true` if this peer can be blocked.
    ///
    /// Only `Myself` cannot be blocked. Actual blocked status is tracked
    /// by the Directory via PrioritySet.
    pub const fn is_blockable(&self) -> bool {
        !matches!(self.address, Address::Myself)
    }

    /// Returns whether the peer's connection and its replacement should be torn down.
    pub fn teardown(&self) -> Teardown {
        self.dialing.teardown(self.eligible())
    }

    /// Returns `true` when a reserved or active connection should be torn down.
    pub fn needs_teardown(&self) -> bool {
        self.teardown().any()
    }

    /// Returns the number of secondary peer sets this peer is part of.
    pub const fn secondary_sets(&self) -> usize {
        self.secondary_sets
    }

    /// Returns the number of primary peer sets this peer is part of.
    pub const fn primary_sets(&self) -> usize {
        self.primary_sets
    }

    /// Return the pair to dial the peer under next ([Self::target]), or `None` if the peer is
    /// not dialed: it is not an outbound target, no valid address is known for it, or no
    /// candidate may be dialed.
    pub fn outbound(
        &self,
        allow_private_ips: bool,
        allow_dns: bool,
        local: &Local<'_, S>,
    ) -> Option<Pair<S>> {
        // Rule the peer out by its role and address before building its candidates.
        if !self.is_outbound_target() {
            return None;
        }
        let ingress = match (&self.address, self.discovered()) {
            (Address::Bootstrapper(ingress), _) => ingress,
            (_, Some(info)) => info.ingress(),
            _ => return None,
        };
        if !ingress.is_valid(allow_private_ips, allow_dns) {
            return None;
        }
        self.target(local)
    }

    /// Check whether this record is dialable at the given time.
    ///
    /// Returns [DialStatus::Now] if the peer can be dialed immediately,
    /// [DialStatus::After] if it will become dialable at a future time,
    /// or [DialStatus::Unavailable] if it is not dialable at all.
    pub fn dialable(
        &self,
        now: SystemTime,
        allow_private_ips: bool,
        allow_dns: bool,
        local: &Local<'_, S>,
    ) -> DialStatus {
        if self.outbound(allow_private_ips, allow_dns, local).is_none() {
            return DialStatus::Unavailable;
        }
        self.dialing.dialable(now)
    }

    /// Return the address to dial the peer at, if known.
    pub const fn ingress(&self) -> Option<&Ingress> {
        match &self.address {
            Address::Unknown | Address::Myself => None,
            Address::Bootstrapper(ingress) => Some(ingress),
            Address::Discovered(info, _) => Some(info.ingress()),
        }
    }

    /// Returns the newest legacy keyed record held under any suite.
    pub fn keyed_record(&self) -> Option<&Signed<N>> {
        self.records
            .iter()
            .filter(|(_, info)| matches!(info, Signed::Keyed(_)))
            .max_by_key(|(_, info)| info.timestamp())
            .map(|(_, info)| info)
    }

    /// Returns the discovered record the peer is dialed at ([Self::redial]).
    pub const fn discovered(&self) -> Option<&Signed<N>> {
        match &self.address {
            Address::Discovered(info, _) => Some(info),
            _ => None,
        }
    }

    /// Get the peer information verified under `suite` if it is sharable. The information is
    /// considered sharable if it is held under `suite` and we are connected to the peer.
    pub fn sharable(&self, suite: &S) -> Option<Signed<N>> {
        self.records
            .iter()
            .find(|(held, _)| held == suite)
            .filter(|_| self.status() == Status::Active)
            .map(|(_, info)| info.clone())
    }

    /// Whether to ask the owner for a newer record on the current link.
    pub fn outdated(&self, suite: &S) -> bool {
        let Some(latest) = self.discovered() else {
            return false;
        };
        let timestamp = latest.timestamp().max(self.refresh_before);
        self.records
            .iter()
            .any(|(held, info)| held == suite && info.timestamp() < timestamp)
    }

    /// Returns `true` if we want to ask for updated peer information for this peer, for a peer set
    /// that registers `suite` for it.
    ///
    /// - Returns `false` for `Myself` addresses.
    /// - Returns `true` for addresses for which we don't have peer info, or none verified under
    ///   `suite`.
    /// - Returns `true` for addresses for which we do have peer info under `suite` if-and-only-if
    ///   we are not connected and have failed to dial at least `min_fails` times.
    pub fn want(&self, suite: &S, min_fails: usize) -> bool {
        match &self.address {
            Address::Myself => false,
            Address::Unknown | Address::Bootstrapper(_) => true,
            Address::Discovered(_, fails) => {
                !self.records.iter().any(|(held, _)| held == suite)
                    || (self.status() != Status::Active && *fails >= min_fails)
            }
        }
    }

    /// Returns `true` if the record can safely be deleted.
    pub const fn deletable(&self) -> bool {
        self.primary_sets == 0
            && self.secondary_sets == 0
            && !self.persistent
            && matches!(self.status(), Status::Inert)
    }

    /// Returns `true` if this peer is eligible for connection.
    ///
    /// A peer is eligible if:
    /// - It is not ourselves
    /// - It is part of at least one primary peer set, at least one secondary peer set, or is
    ///   persistent
    pub const fn eligible(&self) -> bool {
        match self.address {
            Address::Myself => false,
            Address::Bootstrapper(_) | Address::Unknown | Address::Discovered(_, _) => {
                self.primary_sets > 0 || self.secondary_sets > 0 || self.persistent
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticated::discovery::types;
    use commonware_cryptography::secp256r1::standard::{PrivateKey, PublicKey};
    use commonware_runtime::{Runner, deterministic};
    use rstest::rstest;
    use std::net::SocketAddr;

    const NAMESPACE: &[u8] = b"test";

    /// Returns the suites of a local node that no peer set names, under a handshake in which
    /// every two suites pair.
    fn local<S: Clone + PartialEq>() -> Local<'static, S> {
        Local::new(&[], &[], |_, _| true)
    }

    /// Returns the pair of a dial under `peer` that leaves the own suite to the handshake.
    fn pair<S>(peer: S) -> Pair<S> {
        Pair { own: None, peer }
    }

    // Helper function to create signed peer info for testing
    fn create_peer_info<S>(
        signer_seed: u64,
        socket: SocketAddr,
        timestamp: u64,
    ) -> Signed<S::PublicKey>
    where
        S: commonware_cryptography::PrivateKey,
    {
        let signer = S::from_seed(signer_seed);
        Signed::Keyed(types::Info::sign(
            signer.public_key(),
            NAMESPACE,
            socket,
            timestamp,
            |namespace, message| signer.sign(namespace, message),
        ))
    }

    // Common test sockets
    fn test_socket() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 8080))
    }
    fn test_socket2() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 8081))
    }

    // Helper function to compare the contents of two Signed instances
    fn peer_info_contents_are_equal<S: commonware_cryptography::PublicKey>(
        actual: &Signed<S>,
        expected: &Signed<S>,
    ) -> bool {
        match (actual, expected) {
            (Signed::Keyed(a), Signed::Keyed(b)) => {
                a.ingress == b.ingress
                    && a.timestamp == b.timestamp
                    && a.name == b.name
                    && a.signature == b.signature
            }
            (Signed::Named(a), Signed::Named(b)) => a == b,
            _ => false,
        }
    }

    // Helper function to compare an Option<&Signed<S>> with a &Signed<S>
    fn compare_optional_peer_info<S: commonware_cryptography::PublicKey>(
        actual_opt: Option<&Signed<S>>,
        expected: &Signed<S>,
    ) -> bool {
        actual_opt.is_some_and(|actual| peer_info_contents_are_equal(actual, expected))
    }

    /// Returns a record of a peer that a tracked peer set registers under the unit suite.
    fn tracked() -> Record<PublicKey, ()> {
        let mut record = Record::unknown();
        record.register(0, ());
        record
    }

    #[test]
    fn test_unknown_initial_state() {
        let record = Record::<PublicKey, ()>::unknown();
        assert!(matches!(record.address, Address::Unknown));
        assert_eq!(record.status(), Status::Inert);
        assert_eq!(record.primary_sets, 0);
        assert!(!record.persistent);
        assert!(record.ingress().is_none());
        assert!(record.sharable(&()).is_none());
        assert_eq!(record.status(), Status::Inert);
        assert!(record.want(&(), 0), "Should want info for unknown peer");
        assert!(record.deletable());
        assert!(!record.eligible());
    }

    #[test]
    fn test_myself_initial_state() {
        let record = Record::<PublicKey, ()>::myself();
        assert!(matches!(&record.address, Address::Myself));
        assert_eq!(record.status(), Status::Inert);
        assert_eq!(record.primary_sets, 0);
        assert!(record.persistent);
        assert!(record.ingress().is_none());
        assert!(record.sharable(&()).is_none());
        assert_eq!(record.status(), Status::Inert);
        assert!(!record.want(&(), 0), "Should not want info for myself");
        assert!(!record.deletable());
        assert!(!record.eligible());
    }

    #[test]
    fn test_bootstrapper_initial_state() {
        let socket = test_socket();
        let ingress = Ingress::Socket(socket);
        let record = Record::<PublicKey, ()>::bootstrapper(socket, ());
        assert!(matches!(&record.address, Address::Bootstrapper(i) if *i == ingress));
        assert_eq!(record.status(), Status::Inert);
        assert_eq!(record.primary_sets, 0);
        assert!(record.persistent);
        assert_eq!(record.ingress(), Some(&ingress));
        assert!(record.sharable(&()).is_none());
        assert_eq!(record.status(), Status::Inert);
        assert!(record.want(&(), 0), "Should want info for bootstrapper");
        assert!(!record.deletable());
        assert!(record.eligible());
    }

    #[test]
    fn test_unknown_to_discovered() {
        let socket = test_socket();
        let mut record = tracked();
        let peer_info = create_peer_info::<PrivateKey>(1, socket, 1000);

        assert!(record.update((), peer_info.clone()));
        assert_eq!(record.ingress(), Some(peer_info.ingress()));
        assert!(
            matches!(&record.address, Address::Discovered(_, 0))
                && compare_optional_peer_info(record.discovered(), &peer_info),
            "Address should be Discovered with 0 failures"
        );
        assert!(record.sharable(&()).is_none(), "Info not sharable yet");
        assert!(!record.persistent);
    }

    #[test]
    fn test_bootstrapper_to_discovered() {
        let socket = test_socket();
        let mut record = Record::<PublicKey, ()>::bootstrapper(socket, ());
        let peer_info = create_peer_info::<PrivateKey>(2, socket, 1000);

        assert!(record.persistent, "Should start as persistent");
        assert!(record.update((), peer_info.clone()));
        assert_eq!(record.ingress(), Some(peer_info.ingress()));
        assert!(
            matches!(&record.address, Address::Discovered(_, 0))
                && compare_optional_peer_info(record.discovered(), &peer_info),
            "Address should be Discovered with 0 failures"
        );
        assert!(record.sharable(&()).is_none());
        assert!(record.persistent, "Should remain persistent after update");
    }

    #[test]
    fn test_discovered_update_newer_timestamp() {
        let socket = test_socket();
        let mut record = tracked();
        let peer_info_old = create_peer_info::<PrivateKey>(3, socket, 1000);
        let peer_info_new = create_peer_info::<PrivateKey>(3, socket, 2000);

        assert!(record.update((), peer_info_old));
        assert!(record.update((), peer_info_new.clone()));

        assert_eq!(record.ingress(), Some(peer_info_new.ingress()));
        assert!(
            matches!(&record.address, Address::Discovered(_, 0))
                && compare_optional_peer_info(record.discovered(), &peer_info_new),
            "Address should contain newer info"
        );
    }

    #[test]
    fn test_discovered_no_update_older_or_equal_timestamp() {
        let socket = test_socket();
        let mut record = tracked();
        let peer_info_current = create_peer_info::<PrivateKey>(5, socket, 1000);
        let peer_info_older = create_peer_info::<PrivateKey>(5, socket, 500);
        let peer_info_equal = create_peer_info::<PrivateKey>(5, socket, 1000);

        assert!(record.update((), peer_info_current.clone()));

        assert!(!record.update((), peer_info_older));
        assert!(
            matches!(&record.address, Address::Discovered(_, 0))
                && compare_optional_peer_info(record.discovered(), &peer_info_current),
            "Address should not update with older info"
        );

        assert!(!record.update((), peer_info_equal));
        assert!(
            matches!(&record.address, Address::Discovered(_, 0))
                && compare_optional_peer_info(record.discovered(), &peer_info_current),
            "Address should not update with equal timestamp info"
        );
    }

    /// Checks that a record is kept per suite while a tracked set registers that suite, and that a
    /// bootstrapper keeps the record held under the suite of the last set that names it once that
    /// set is evicted.
    #[test]
    fn test_records_follow_their_suites() {
        let mut record = Record::<PublicKey, u8>::bootstrapper(test_socket(), 0);
        record.register(0, 1);
        record.register(1, 2);

        // A record under a suite no set registers is refused, and one under each other is held.
        let old = create_peer_info::<PrivateKey>(1, test_socket2(), 100);
        let new = create_peer_info::<PrivateKey>(1, test_socket2(), 200);
        assert!(!record.update(0, old.clone()));
        assert!(record.update(1, old.clone()));
        assert!(record.update(2, new.clone()));
        assert!(compare_optional_peer_info(record.discovered(), &new));

        // Evicting the set of a suite drops the record held under it.
        record.unregister(0);
        assert!(!record.update(1, old));
        assert_eq!(record.records.len(), 1);

        // Evicting the last set keeps its suite and the record held under it.
        record.unregister(1);
        assert_eq!(record.suites(), [2]);
        assert_eq!(record.records.len(), 1);
        assert!(compare_optional_peer_info(record.discovered(), &new));
    }

    /// Checks that a bootstrapper keeps the address it learned when a set first names it under
    /// another suite. The record learned under its configured suite is dropped and no longer
    /// shared, and the set asks for one under its own suite.
    #[test]
    fn test_bootstrapper_keeps_learned_address_when_its_suite_changes() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<PublicKey, u8>::bootstrapper(test_socket(), 0);
            let learned = create_peer_info::<PrivateKey>(1, test_socket2(), 100);
            assert!(record.update(0, learned.clone()));
            assert_eq!(record.ingress(), Some(learned.ingress()));

            // A set names it under another suite, which drops the only record held.
            record.register(0, 1);
            assert_eq!(record.ingress(), Some(learned.ingress()));
            assert!(record.records.is_empty());
            assert!(record.want(&1, 1));
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, pair(1), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(0), ConnectResult::Session);
            assert!(record.sharable(&0).is_none());
            assert!(record.sharable(&1).is_none());

            // The learned address and latest suite survive eviction and disconnect.
            record.unregister(0);
            assert!(record.release(0));
            assert_eq!(record.ingress(), Some(learned.ingress()));
            assert_eq!(record.target(&local()), Some(pair(1)));
            assert!(!record.update(0, learned));
        });
    }

    /// Checks that failed dials count against the dial address and restart when a strictly newer
    /// record replaces it, whatever suite that record was verified under. A record with the same
    /// timestamp under an older suite leaves both.
    #[test]
    fn test_failed_dials_follow_the_dial_address() {
        let mut record = Record::<PublicKey, u8>::unknown();
        record.register(0, 1);
        record.register(1, 2);
        let x = create_peer_info::<PrivateKey>(1, test_socket(), 100);
        let x_ingress = x.ingress().clone();
        assert!(record.update(2, x));
        record.dial_failure(&x_ingress);
        record.dial_failure(&x_ingress);
        assert!(matches!(&record.address, Address::Discovered(_, 2)));
        assert!(record.want(&2, 2));

        // A failure at another address does not count.
        let y = create_peer_info::<PrivateKey>(1, test_socket2(), 100);
        let y_ingress = y.ingress().clone();
        record.dial_failure(&y_ingress);
        assert!(matches!(&record.address, Address::Discovered(_, 2)));

        // A record with the same timestamp at another address is held for its suite and leaves
        // the dial address and the count.
        assert!(record.update(1, y));
        assert_eq!(record.ingress(), Some(&x_ingress));
        assert!(matches!(&record.address, Address::Discovered(_, 2)));

        // A newer record under the older suite moves the dial address and restarts the count.
        let newer = create_peer_info::<PrivateKey>(1, test_socket2(), 200);
        assert!(record.update(1, newer));
        assert_eq!(record.ingress(), Some(&y_ingress));
        assert!(matches!(&record.address, Address::Discovered(_, 0)));
        assert!(!record.want(&2, 2));

        // Failures count against the new address alone.
        record.dial_failure(&x_ingress);
        assert!(matches!(&record.address, Address::Discovered(_, 0)));
        record.dial_failure(&y_ingress);
        assert!(matches!(&record.address, Address::Discovered(_, 1)));
    }

    /// Checks that a peer is not dialed at a record whose suite was evicted while a record is
    /// held under a suite still accepted, although the evicted one carries the later timestamp.
    ///
    /// ```text
    ///   suite 1, set 0     record at Y, timestamp 200     dialed while suite 1 is accepted
    ///   suite 2, set 1     record at X, timestamp 100     dialed once set 0 is evicted
    /// ```
    #[test]
    fn test_dial_address_leaves_an_evicted_suite() {
        let mut record = Record::<PublicKey, u8>::unknown();
        record.register(0, 1);
        record.register(1, 2);

        // Under suite 1, a record with a later timestamp than the one under suite 2.
        let later = create_peer_info::<PrivateKey>(1, test_socket2(), 200);
        assert!(record.update(1, later.clone()));
        let current = create_peer_info::<PrivateKey>(1, test_socket(), 100);
        assert!(record.update(2, current.clone()));
        assert_eq!(record.ingress(), Some(later.ingress()));

        // Set 0 is evicted, and suite 1 with it.
        record.unregister(0);
        assert_eq!(record.ingress(), Some(current.ingress()));

        // The record under suite 2 arrives again and changes nothing.
        assert!(!record.update(2, current));
        assert_eq!(record.ingress(), Some(&Ingress::from(test_socket())));
    }

    /// Checks that the address of a peer whose only record was dropped with its suite is kept,
    /// with its count of failed dials, until a record under an accepted suite arrives. That
    /// record is dialed whatever its timestamp, and the count restarts.
    #[test]
    fn test_dial_address_without_a_record_gives_way_to_the_first_accepted_one() {
        let mut record = Record::<PublicKey, u8>::unknown();
        record.register(0, 1);
        record.register(1, 2);

        // The only record is held under suite 1, and two dials of it fail.
        let later = create_peer_info::<PrivateKey>(1, test_socket2(), 200);
        assert!(record.update(1, later.clone()));
        record.dial_failure(later.ingress());
        record.dial_failure(later.ingress());

        // Set 0 is evicted. No record is held, so the address and the count stay.
        record.unregister(0);
        assert!(record.records.is_empty());
        assert_eq!(record.ingress(), Some(later.ingress()));
        assert!(matches!(&record.address, Address::Discovered(_, 2)));

        // A record under suite 2 with an older timestamp arrives and is dialed.
        let current = create_peer_info::<PrivateKey>(1, test_socket(), 100);
        assert!(record.update(2, current.clone()));
        assert_eq!(record.ingress(), Some(current.ingress()));
        assert!(matches!(&record.address, Address::Discovered(_, 0)));
    }

    /// Checks the count of failed dials when an eviction drops the record a peer is dialed at.
    /// The count is kept when the newest record still held gives the same address, and
    /// restarts when it gives another.
    #[rstest]
    // The record under suite 2 is the one dropped with suite 1.
    #[case::same_record(test_socket2(), 200, 2)]
    // An older record at the same address.
    #[case::same_address(test_socket2(), 100, 2)]
    // An older record at another address.
    #[case::another_address(test_socket(), 100, 0)]
    fn test_failed_dials_across_an_eviction(
        #[case] socket: SocketAddr,
        #[case] timestamp: u64,
        #[case] fails: usize,
    ) {
        let mut record = Record::<PublicKey, u8>::unknown();
        record.register(0, 1);
        record.register(1, 2);

        // The peer is dialed at the record under suite 1, and two dials of it fail.
        let dialed = create_peer_info::<PrivateKey>(1, test_socket2(), 200);
        assert!(record.update(1, dialed.clone()));
        let kept = create_peer_info::<PrivateKey>(1, socket, timestamp);
        assert!(record.update(2, kept.clone()));
        record.dial_failure(dialed.ingress());
        record.dial_failure(dialed.ingress());
        assert!(matches!(&record.address, Address::Discovered(_, 2)));

        // Set 0 is evicted, and the peer is dialed at the record under suite 2.
        record.unregister(0);
        assert!(compare_optional_peer_info(record.discovered(), &kept));
        assert!(matches!(&record.address, Address::Discovered(_, count) if *count == fails));
    }

    /// Checks that of two records with the same timestamp the one under the suite of the
    /// newest set is dialed, in whichever order they arrive.
    #[rstest]
    #[case::newest_suite_first(true)]
    #[case::newest_suite_last(false)]
    fn test_dial_address_of_equal_timestamps_follows_the_newest_set(#[case] newest_first: bool) {
        let mut record = Record::<PublicKey, u8>::unknown();
        record.register(0, 1);
        record.register(1, 2);
        let older_suite = (1, create_peer_info::<PrivateKey>(1, test_socket2(), 100));
        let newest_suite = (2, create_peer_info::<PrivateKey>(1, test_socket(), 100));
        let expected = newest_suite.1.ingress().clone();
        let mut arrivals = [newest_suite, older_suite];
        if !newest_first {
            arrivals.reverse();
        }
        for (suite, info) in arrivals {
            assert!(record.update(suite, info));
        }
        assert_eq!(record.ingress(), Some(&expected));
    }

    /// Returns a peer that set 0 registers under suite 1, dialed at a record with timestamp 200
    /// under that suite, once set 0 is evicted while a dial of the peer is reserved. No tracked
    /// set names the peer and its record is not deleted. Returns it with that record.
    fn unnamed(context: &mut deterministic::Context) -> (Record<PublicKey, u8>, Signed<PublicKey>) {
        let mut record = Record::<PublicKey, u8>::unknown();
        record.increment_primary();
        record.register(0, 1);
        let current = create_peer_info::<PrivateKey>(1, test_socket2(), 200);
        assert!(record.update(1, current.clone()));
        assert_eq!(
            record.reserve(context, Duration::ZERO, 0, both(1), None),
            ReserveResult::Reserved
        );
        record.decrement_primary();
        record.unregister(0);
        assert!(!record.deletable());
        assert_eq!(record.ingress(), Some(current.ingress()));
        (record, current)
    }

    /// Checks that the record of a peer survives while no tracked set names it, as long as the
    /// peer itself is kept. It stays unused meanwhile. A set that names the peer again under
    /// the same suite finds it, so the peer is known and an older record is refused.
    ///
    /// ```text
    ///   set 0, suite 1      record Y, time 200, a dial is reserved
    ///   no set              the record is kept and not used, no record is accepted
    ///   set 1, suite 1      Y is held: the peer is known, X with time 100 is refused
    /// ```
    #[test]
    fn test_records_are_kept_while_no_set_names_the_peer() {
        deterministic::Runner::default().start(|mut context| async move {
            // While no set names the peer, no record is accepted and the address stays.
            let (mut record, current) = unnamed(&mut context);
            let later = create_peer_info::<PrivateKey>(1, test_socket(), 300);
            assert!(!record.update(1, later));
            assert_eq!(record.records.len(), 1);
            assert_eq!(record.ingress(), Some(current.ingress()));

            // Set 1 names the peer again under suite 1. An older record is refused.
            record.increment_primary();
            record.register(1, 1);
            let older = create_peer_info::<PrivateKey>(1, test_socket(), 100);
            assert!(!record.update(1, older));
            assert_eq!(record.ingress(), Some(current.ingress()));
            assert!(!record.want(&1, 1));
        });
    }

    /// Checks that a set that names a peer again under another suite drops the record kept
    /// while no set named it. The address stays until a record under the new suite arrives,
    /// whatever its timestamp.
    #[test]
    fn test_records_are_dropped_when_a_peer_returns_under_another_suite() {
        deterministic::Runner::default().start(|mut context| async move {
            let (mut record, current) = unnamed(&mut context);
            record.increment_primary();
            record.register(1, 2);
            assert!(record.records.is_empty());
            assert_eq!(record.ingress(), Some(current.ingress()));
            assert!(record.want(&2, 1));

            // An older record under suite 2 arrives and is dialed.
            let older = create_peer_info::<PrivateKey>(1, test_socket(), 100);
            assert!(record.update(2, older.clone()));
            assert_eq!(record.ingress(), Some(older.ingress()));
        });
    }

    #[test]
    fn test_update_myself() {
        let mut record_myself = Record::<PublicKey, ()>::myself();
        record_myself.register(0, ());
        let other_info = create_peer_info::<PrivateKey>(1, test_socket2(), 200);
        let newer_my_info = create_peer_info::<PrivateKey>(0, test_socket(), 300);

        // Cannot update Myself record with other info or newer self info
        assert!(!record_myself.update((), other_info));
        assert!(!record_myself.update((), newer_my_info));
        assert!(
            matches!(&record_myself.address, Address::Myself),
            "Myself record should remain unchanged"
        );
    }

    #[test]
    fn test_update_with_different_public_key() {
        // While unlikely in normal operation (update uses Info tied to a specific record),
        // the `update` method itself doesn't check the public key matches.
        let socket = test_socket();
        let mut record = tracked();

        let peer_info_pk1_ts1000 = create_peer_info::<PrivateKey>(10, socket, 1000);
        let peer_info_pk2_ts2000 = create_peer_info::<PrivateKey>(11, socket, 2000);

        assert!(record.update((), peer_info_pk1_ts1000.clone()));
        assert!(
            matches!(&record.address, Address::Discovered(_, 0))
                && compare_optional_peer_info(record.discovered(), &peer_info_pk1_ts1000)
        );

        // Update should succeed based on newer timestamp, even if PK differs (though context matters)
        assert!(
            record.update((), peer_info_pk2_ts2000.clone()),
            "Update should succeed based on newer timestamp"
        );
        assert!(
            matches!(&record.address, Address::Discovered(_, 0))
                && compare_optional_peer_info(record.discovered(), &peer_info_pk2_ts2000)
        );
    }

    #[test]
    fn test_increment_decrement_and_deletable() {
        // Test Unknown (not persistent)
        let mut record_unknown = tracked();
        assert!(record_unknown.deletable());
        record_unknown.increment_primary(); // primary_sets = 1
        assert!(!record_unknown.deletable());
        record_unknown.decrement_primary(); // primary_sets = 0
        assert!(record_unknown.deletable());

        // Test Discovered (not persistent)
        let peer_info = create_peer_info::<PrivateKey>(7, test_socket(), 1000);
        let mut record_disc = tracked();
        assert!(record_disc.update((), peer_info));
        assert!(record_disc.deletable());
        record_disc.increment_primary(); // primary_sets = 1
        assert!(!record_disc.deletable());
        record_disc.decrement_primary(); // primary_sets = 0
        assert!(record_disc.deletable());

        // Test Bootstrapper (persistent)
        let mut record_boot = Record::<PublicKey, ()>::bootstrapper(test_socket(), ());
        assert!(!record_boot.deletable()); // Persistent
        record_boot.increment_primary(); // primary_sets = 1
        assert!(!record_boot.deletable());
        record_boot.decrement_primary(); // primary_sets = 0
        assert!(!record_boot.deletable()); // Still persistent

        // Test Myself (persistent)
        let mut record_myself = Record::<PublicKey, ()>::myself();
        assert!(!record_myself.deletable()); // Persistent
        record_myself.increment_primary(); // primary_sets = 1
        assert!(!record_myself.deletable());
        record_myself.decrement_primary(); // primary_sets = 0
        assert!(!record_myself.deletable()); // Still persistent
    }

    #[test]
    #[should_panic]
    fn test_decrement_panics_at_zero() {
        let mut record = tracked();
        assert_eq!(record.primary_sets, 0);
        record.decrement_primary(); // Panics
    }

    #[test]
    fn test_is_blockable() {
        // Myself is not blockable
        let record_myself = Record::<PublicKey, ()>::myself();
        assert!(!record_myself.is_blockable());

        // Bootstrapper is blockable
        let record_boot = Record::<PublicKey, ()>::bootstrapper(test_socket(), ());
        assert!(record_boot.is_blockable());

        // Unknown is blockable
        let record_unknown = tracked();
        assert!(record_unknown.is_blockable());

        // Discovered is blockable
        let peer_info = create_peer_info::<PrivateKey>(1, test_socket(), 1000);
        let mut record_disc = tracked();
        assert!(record_disc.update((), peer_info));
        assert!(record_disc.is_blockable());
    }

    #[test]
    fn test_status_transitions_reserve_connect_release() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = tracked();

            assert_eq!(record.status(), Status::Inert);
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, pair(()), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.status(), Status::Reserved);

            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, pair(()), None),
                ReserveResult::Unavailable,
                "Cannot re-reserve when Reserved"
            );
            assert_eq!(record.status(), Status::Reserved);

            record.connect(());
            assert_eq!(record.status(), Status::Active);

            assert_eq!(
                record.target(&local()),
                None,
                "Nothing to dial when Active under the only pair"
            );
            assert_eq!(record.status(), Status::Active);

            record.release(0);
            assert_eq!(record.status(), Status::Inert);

            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, pair(()), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.status(), Status::Reserved);
            record.release(0);
            assert_eq!(record.status(), Status::Inert);
        });
    }

    #[test]
    fn test_needs_teardown_after_losing_eligibility() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = tracked();
            record.increment_primary();

            assert!(!record.needs_teardown());
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, pair(()), None),
                ReserveResult::Reserved
            );
            assert!(!record.needs_teardown());

            record.decrement_primary();
            assert!(record.needs_teardown());

            record.connect(());
            assert!(record.needs_teardown());

            record.release(0);
            assert!(!record.needs_teardown());
        });
    }

    #[test]
    #[should_panic]
    fn test_connect_when_not_reserved_panics_from_inert() {
        let mut record = tracked();
        record.connect(()); // Should panic
    }

    #[test]
    #[should_panic]
    fn test_connect_when_active_panics() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = tracked();
            record.reserve(&mut context, Duration::ZERO, 0, pair(()), None);
            record.connect(());
            record.connect(()); // Should panic
        });
    }

    #[test]
    #[should_panic]
    fn test_release_when_inert_panics() {
        let mut record = tracked();
        record.release(0);
    }

    #[test]
    fn test_sharable_logic() {
        deterministic::Runner::default().start(|mut context| async move {
            let socket = test_socket();
            let peer_info_data = create_peer_info::<PrivateKey>(12, socket, 100);

            // Unknown: Not sharable
            let record_unknown = tracked();
            assert!(record_unknown.sharable(&()).is_none());

            // Myself: Not sharable, as the directory signs the local record
            let record_myself = Record::<PublicKey, ()>::myself();
            assert!(record_myself.sharable(&()).is_none());

            // Bootstrapper (no Info yet): Not sharable
            let record_boot = Record::<PublicKey, ()>::bootstrapper(socket, ());
            assert!(record_boot.sharable(&()).is_none());

            // Discovered but not Active: Not sharable
            let mut record_disc = tracked();
            assert!(record_disc.update((), peer_info_data.clone()));
            assert!(record_disc.sharable(&()).is_none()); // Status Inert
            record_disc.reserve(&mut context, Duration::ZERO, 0, pair(()), None);
            assert!(record_disc.sharable(&()).is_none()); // Status Reserved

            // Discovered and Active: Sharable
            record_disc.connect(());
            assert!(compare_optional_peer_info(
                record_disc.sharable(&()).as_ref(),
                &peer_info_data
            ));

            // Released after Active: Not sharable
            record_disc.release(0);
            assert!(record_disc.sharable(&()).is_none());
        });
    }

    #[test]
    fn test_reserved_status_check() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = tracked();
            assert_eq!(record.status(), Status::Inert);
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, pair(()), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.status(), Status::Reserved);
            record.connect(());
            assert_eq!(record.status(), Status::Active);
            record.release(0);
            assert_eq!(record.status(), Status::Inert);
        });
    }

    #[test]
    fn test_dial_failure_and_dial_success() {
        let socket = test_socket();
        let ingress = Ingress::Socket(socket);
        let peer_info = create_peer_info::<PrivateKey>(18, socket, 1000);
        let mut record = tracked();

        // Cannot fail dial before discovered
        record.dial_failure(&ingress);
        assert!(matches!(record.address, Address::Unknown));

        // Discover
        assert!(record.update((), peer_info));
        assert!(matches!(&record.address, Address::Discovered(_, 0)));

        // Fail dial 1
        record.dial_failure(&ingress);
        assert!(matches!(&record.address, Address::Discovered(_, 1)));

        // Fail dial 2
        record.dial_failure(&ingress);
        assert!(matches!(&record.address, Address::Discovered(_, 2)));

        // Fail dial for wrong ingress
        let wrong_ingress = Ingress::Socket(test_socket2());
        record.dial_failure(&wrong_ingress);
        assert!(
            matches!(&record.address, Address::Discovered(_, 2)),
            "Failure count should not change for wrong ingress"
        );

        // Success resets failures
        record.dial_success();
        assert!(
            matches!(&record.address, Address::Discovered(_, 0)),
            "Failures should reset"
        );

        // Fail dial again
        record.dial_failure(&ingress);
        assert!(matches!(&record.address, Address::Discovered(_, 1)));
    }

    #[test]
    fn test_want_logic_with_min_fails() {
        deterministic::Runner::default().start(|mut context| async move {
            let socket = test_socket();
            let ingress = Ingress::Socket(socket);
            let peer_info = create_peer_info::<PrivateKey>(13, socket, 100);
            let min_fails = 2;

            // Unknown and Bootstrapper always want info
            assert!(tracked().want(&(), min_fails));
            assert!(Record::<PublicKey, ()>::bootstrapper(socket, ()).want(&(), min_fails));

            // Myself never wants info
            assert!(!Record::<PublicKey, ()>::myself().want(&(), min_fails));

            let mut record_disc = tracked();
            assert!(record_disc.update((), peer_info));

            // Status Inert
            assert!(
                !record_disc.want(&(), min_fails),
                "Should not want when fails=0 < min_fails"
            );
            record_disc.dial_failure(&ingress); // fails = 1
            assert!(
                !record_disc.want(&(), min_fails),
                "Should not want when fails=1 < min_fails"
            );
            record_disc.dial_failure(&ingress); // fails = 2
            assert!(
                record_disc.want(&(), min_fails),
                "Should want when fails=2 >= min_fails"
            );

            // Status Reserved
            record_disc.reserve(&mut context, Duration::ZERO, 0, pair(()), None);
            assert!(
                record_disc.want(&(), min_fails),
                "Should still want when Reserved and fails >= min_fails"
            );

            // Status Active
            record_disc.connect(());
            assert!(
                !record_disc.want(&(), min_fails),
                "Should not want when Active"
            );

            // Status Inert again (after release)
            record_disc.release(0);
            assert!(record_disc.want(&(), min_fails));

            // Reset failures
            record_disc.dial_success(); // Reset failures
            assert!(
                !record_disc.want(&(), min_fails),
                "Should not want when Inert and fails=0"
            );
            record_disc.dial_failure(&ingress); // fails = 1
            assert!(!record_disc.want(&(), min_fails));
            record_disc.dial_failure(&ingress); // fails = 2
            assert!(record_disc.want(&(), min_fails));
        });
    }

    #[test]
    fn test_deletable_logic_detailed() {
        deterministic::Runner::default().start(|mut context| async move {
            let peer_info = create_peer_info::<PrivateKey>(14, test_socket(), 100);

            // Persistent records are never deletable regardless of sets count
            assert!(!Record::<PublicKey, ()>::myself().deletable());
            assert!(!Record::<PublicKey, ()>::bootstrapper(test_socket(), ()).deletable());
            let mut record_pers = Record::<PublicKey, ()>::bootstrapper(test_socket(), ());
            assert!(record_pers.update((), peer_info));
            assert!(!record_pers.deletable());

            // Non-persistent records depend on sets count and status
            let mut record = tracked(); // Not persistent
            assert_eq!(record.primary_sets, 0);
            assert_eq!(record.status(), Status::Inert);
            assert!(record.deletable()); // primary_sets = 0, !persistent, Inert

            record.increment_primary(); // primary_sets = 1
            assert!(!record.deletable()); // primary_sets != 0

            record.reserve(&mut context, Duration::ZERO, 0, pair(()), None); // status = Reserved
            assert!(!record.deletable()); // status != Inert

            record.connect(()); // status = Active
            assert!(!record.deletable()); // status != Inert

            record.release(0); // status = Inert
            assert!(!record.deletable()); // primary_sets != 0

            record.decrement_primary(); // primary_sets = 0
            assert!(record.deletable()); // primary_sets = 0, !persistent, Inert
        });
    }

    #[test]
    fn test_eligible_logic() {
        let peer_info = create_peer_info::<PrivateKey>(16, test_socket(), 100);

        // Myself is never eligible
        assert!(!Record::<PublicKey, ()>::myself().eligible());

        // Persistent records (Bootstrapper) are allowed even with sets=0
        assert!(Record::<PublicKey, ()>::bootstrapper(test_socket(), ()).eligible());
        let mut record_pers = Record::<PublicKey, ()>::bootstrapper(test_socket(), ());
        assert!(record_pers.update((), peer_info.clone()));
        assert!(record_pers.eligible());

        // Non-persistent records (Unknown, Discovered) require sets > 0
        let mut record_unknown = tracked();
        assert!(!record_unknown.eligible()); // primary_sets = 0, !persistent
        record_unknown.increment_primary(); // primary_sets = 1
        assert!(record_unknown.eligible()); // primary_sets > 0
        record_unknown.decrement_primary(); // primary_sets = 0
        assert!(!record_unknown.eligible());

        let mut record_disc = tracked();
        assert!(record_disc.update((), peer_info));
        assert!(!record_disc.eligible()); // primary_sets = 0, !persistent
        record_disc.increment_primary(); // primary_sets = 1
        assert!(record_disc.eligible()); // primary_sets > 0
    }

    /// Checks that every reservation obeys [Record::cooling], including a preferred suite.
    #[test]
    fn test_replacement_waits_for_cooldown() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<PublicKey, u8>::bootstrapper(test_socket(), 0);
            for (index, suite) in [(0, 1), (1, 2), (2, 3)] {
                record.register(index, suite);
            }
            let interval = Duration::from_secs(5);
            let now = context.current();

            // Any reservation starts the cooldown for every suite.
            assert_eq!(
                record.reserve(&mut context, interval, 0, pair(2), None),
                ReserveResult::Reserved
            );
            record.release(0);
            assert!(record.cooling(now));
            for suite in [1, 2, 3] {
                assert_eq!(
                    record.reserve(&mut context, interval, 1, pair(suite), None),
                    ReserveResult::RateLimited
                );
            }
            assert!(matches!(
                record.dialable(now, true, true, &local()),
                DialStatus::After(_)
            ));

            // Once the cooldown elapses, the preferred suite can reserve.
            context.sleep(interval).await;
            assert!(!record.cooling(context.current()));
            assert_eq!(
                record.reserve(&mut context, interval, 1, pair(3), None),
                ReserveResult::Reserved
            );
        });
    }

    /// Checks which pairs a peer with a connection is admitted under: none during the
    /// cooldown or while a replacement is reserved, and the candidates ahead of its pair once
    /// the cooldown ends.
    #[test]
    fn test_admitted_within_the_cooldown() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<PublicKey, u8>::bootstrapper(test_socket(), 0);
            for (index, suite) in [(0, 1), (1, 2), (2, 3)] {
                record.register(index, suite);
            }
            // The same sets name the local node under the same suites, so each set gives a
            // candidate pair.
            let own = [(0, 1), (1, 2), (2, 3)];
            let local = Local::new(&own, &[], |_, _| true);
            let interval = Duration::from_secs(5);
            let now = context.current();

            // Connect under the oldest suite. Nothing is admitted during the cooldown.
            assert_eq!(
                record.reserve(
                    &mut context,
                    interval,
                    0,
                    Pair {
                        own: Some(1),
                        peer: 1
                    },
                    None,
                ),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(1), ConnectResult::Session);
            assert!(record.admitted(now, &local).is_empty());
            assert_eq!(
                record.admitted(now + interval, &local),
                [(3, Some(3)), (2, Some(2))]
            );

            // After the cooldown, a reserved replacement takes the only free slot.
            context.sleep(interval).await;
            let later = context.current();
            assert_eq!(
                record.reserve(
                    &mut context,
                    interval,
                    1,
                    Pair {
                        own: Some(2),
                        peer: 2
                    },
                    None,
                ),
                ReserveResult::Reserved
            );
            assert!(record.admitted(later, &local).is_empty());
            assert!(record.admitted(later + interval, &local).is_empty());

            // Once it is released, replacement waits for the new cooldown to end.
            assert!(!record.release(1));
            assert!(record.admitted(later, &local).is_empty());
            assert_eq!(
                record.admitted(later + interval, &local),
                [(3, Some(3)), (2, Some(2))]
            );
        });
    }

    /// Checks that a bootstrapper is reached under its configured suite until a tracked peer set
    /// names it, and keeps the suite and connection of the latest set that named it after that
    /// set is evicted.
    #[test]
    fn test_bootstrapper_keeps_suite_of_latest_set() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<PublicKey, u8>::bootstrapper(test_socket(), 2);
            assert_eq!(record.suite(), Some(&2));
            assert_eq!(record.suites(), [2]);

            // A tracked set replaces the configured suite. Connect under it.
            record.register(0, 7);
            assert_eq!(record.suite(), Some(&7));
            assert_eq!(record.suites(), [7]);
            assert_eq!(
                record.reserve(&mut context, Duration::from_secs(5), 0, pair(7), None,),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(0), ConnectResult::Session);

            // Evicting the set keeps its suite and the connection.
            record.unregister(0);
            assert_eq!(record.suite(), Some(&7));
            assert_eq!(record.suites(), [7]);
            assert!(!record.needs_teardown());
        });
    }

    /// Checks that only a bootstrapper keeps a connection whose suite no tracked set registers
    /// any more. Set 1 gives the peer suite 2 and set 0, which registered the suite of the
    /// connection, is evicted. The connection of a bootstrapper stays open and is to be replaced
    /// under suite 2, and its old suite admits no new connection. The connection of any other
    /// peer must close.
    #[rstest]
    #[case::bootstrapper(true)]
    #[case::peer(false)]
    fn test_only_a_bootstrapper_keeps_a_connection_under_a_replaced_suite(
        #[case] bootstrapper: bool,
    ) {
        deterministic::Runner::default().start(|mut context| async move {
            // Connect under suite 1, which set 0 registers.
            let mut record = if bootstrapper {
                Record::<PublicKey, u8>::bootstrapper(test_socket(), 1)
            } else {
                Record::unknown()
            };
            record.increment_primary();
            record.register(0, 1);
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, both(1), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(1), ConnectResult::Session);

            // Set 1 registers suite 2 and set 0 is evicted.
            record.increment_primary();
            record.register(1, 2);
            assert!(!record.needs_teardown());
            record.decrement_primary();
            record.unregister(0);
            assert_eq!(record.suites(), [2]);
            assert_eq!(record.needs_teardown(), !bootstrapper);

            // The connection of the bootstrapper ranks behind the pair of suite 2, which is
            // dialed to replace it. Suite 1 admits no new connection.
            if bootstrapper {
                let own = [(1, 2)];
                let local = Local::new(&own, &[], |_, _| true);
                record.reorder(&local);
                assert_eq!(record.target(&local), Some(both(2)));
                assert_eq!(
                    record.decide(context.current(), &local).pairs,
                    [(2, Some(2))]
                );
                assert_eq!(
                    record.reserve(&mut context, Duration::ZERO, 1, both(1), None),
                    ReserveResult::Unavailable
                );
            }
        });
    }

    #[test]
    fn test_reserve_with_unbounded_cooldown_does_not_panic() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = tracked();
            record.increment_primary();

            // The reservation cooldown saturates, so the jittered dial deadline must as well.
            assert_eq!(
                record.reserve(&mut context, Duration::MAX, 0, pair(()), None),
                ReserveResult::Reserved
            );
            record.release(0);
            assert_eq!(
                record.reserve(&mut context, Duration::MAX, 0, pair(()), None),
                ReserveResult::RateLimited
            );
        });
    }

    /// Returns a record of a peer that tracked sets register under `suites`, as (index, suite),
    /// with the address of a bootstrapper so it can be dialed.
    fn registered(suites: &[(u64, u8)]) -> Record<PublicKey, u8> {
        let mut record = Record::<PublicKey, u8>::bootstrapper(test_socket(), 0);
        for (index, suite) in suites {
            record.register(*index, *suite);
        }
        record.increment_primary();
        record
    }

    /// Returns the pair of a connection under suite `suite` at both ends.
    const fn both(suite: u8) -> Pair<u8> {
        Pair {
            own: Some(suite),
            peer: suite,
        }
    }

    /// Checks that each failed dial moves the next dial to the next candidate and the last one
    /// wraps to the first, also when the peer claimed to dial while the dial was reserved, and
    /// that a connection returns it to the first candidate.
    #[test]
    fn test_dial_position_follows_failures_and_connections() {
        deterministic::Runner::default().start(|mut context| async move {
            // Sets 0 and 1 register both ends under 1 and 2: the candidates are (2, 2), (1, 1).
            let own = [(0, 1), (1, 2)];
            let local = Local::new(&own, &[], |_, _| true);
            let mut record = registered(&own);
            let now = context.current();
            let mut dial = |record: &mut Record<PublicKey, u8>, id: u64| {
                let pair = record.target(&local).unwrap();
                assert_eq!(
                    record.reserve(&mut context, Duration::ZERO, id, pair.clone(), None),
                    ReserveResult::Reserved
                );
                pair
            };

            // Each failed dial moves to the next candidate, and the last wraps to the first.
            for (id, expected) in [(0, 2), (1, 1), (2, 2)] {
                assert_eq!(dial(&mut record, id), both(expected));
                assert!(record.release(id));
            }

            // A dial that fails after a claim of the peer arrived while it was reserved moves too.
            // The decision for the claim changes nothing.
            assert_eq!(dial(&mut record, 3), both(1));
            assert!(record.decide(now, &local).pairs.is_empty());
            assert!(record.release(3));
            assert_eq!(record.target(&local), Some(both(2)));

            // A connection returns the next dial to the first candidate, also once it closes.
            // The dial that connects runs under the second candidate, so the first one is next
            // only because the connection returned the dial order to its start.
            assert_eq!(dial(&mut record, 4), both(2));
            assert!(record.release(4));
            assert_eq!(dial(&mut record, 5), both(1));
            assert_eq!(record.connect(1), ConnectResult::Session);
            assert!(record.release(5));
            assert_eq!(record.target(&local), Some(both(2)));
            assert_eq!(dial(&mut record, 6), both(2));
            assert!(record.release(6));
            assert_eq!(record.target(&local), Some(both(1)));
        });
    }

    /// Checks that the first dial after a connection closed runs under the pair after the one
    /// tried last, whatever the number of replacement dials that failed before.
    ///
    /// ```text
    ///   order (3, 3) (2, 2) (1, 1), connection under (1, 1)
    ///   replacement dials fail under (3, 3), (2, 2), (3, 3)
    ///   (1, 1) closes     the next dial runs under (2, 2)
    /// ```
    #[test]
    fn test_dial_after_a_connection_closed_follows_the_pair_tried_last() {
        deterministic::Runner::default().start(|mut context| async move {
            let own = [(0, 1), (1, 2), (2, 3)];
            let local = Local::new(&own, &[], |_, _| true);
            let mut record = registered(&own);
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, both(1), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(1), ConnectResult::Session);

            // Three replacement dials fail, the last one under (3, 3).
            for (id, expected) in [(1, 3), (2, 2), (3, 3)] {
                assert_eq!(record.target(&local), Some(both(expected)));
                assert_eq!(
                    record.reserve(&mut context, Duration::ZERO, id, both(expected), None),
                    ReserveResult::Reserved
                );
                assert!(!record.release(id));
            }

            // The connection closes, and the pair after (3, 3) is dialed.
            assert!(record.release(0));
            assert_eq!(record.target(&local), Some(both(2)));
        });
    }

    /// Checks that a bootstrapper is dialed before any peer set is registered, under its
    /// configured suite with the choice of the handshake, and again under that pair after each
    /// failed dial.
    #[test]
    fn test_bootstrapper_is_dialed_before_any_set_is_registered() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<PublicKey, u8>::bootstrapper(test_socket(), 5);
            let local = Local::new(&[], &[], |_, _| true);
            let configured = Pair { own: None, peer: 5 };
            for id in 0..3 {
                assert_eq!(record.target(&local), Some(configured.clone()));
                assert_eq!(
                    record.reserve(&mut context, Duration::ZERO, id, configured.clone(), None),
                    ReserveResult::Reserved
                );
                assert!(record.release(id));
            }
        });
    }

    /// Checks that a peer with a connection is dialed only under the candidates ahead of the
    /// pair of that connection, whatever the number of failed dials, and not at all once it is
    /// connected under the first candidate.
    #[test]
    fn test_replacement_dials_only_candidates_ahead_of_the_link() {
        deterministic::Runner::default().start(|mut context| async move {
            // The candidates are (3, 3), (2, 2), (1, 1). Connect under (2, 2).
            let own = [(0, 1), (1, 2), (2, 3)];
            let local = Local::new(&own, &[], |_, _| true);
            let mut record = registered(&own);
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, both(2), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(2), ConnectResult::Session);

            // Every failed replacement dial tries (3, 3) again.
            for id in 1..4 {
                let pair = record.target(&local).unwrap();
                assert_eq!(pair, both(3));
                assert_eq!(
                    record.reserve(&mut context, Duration::ZERO, id, pair, None),
                    ReserveResult::Reserved
                );
                assert!(!record.release(id));
            }

            // Under (3, 3) nothing is ahead, so the peer is not dialed.
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 4, both(3), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(3), ConnectResult::Replacement);
            assert!(record.release(0));
            assert_eq!(record.target(&local), None);
            let now = context.current();
            assert_eq!(
                record.dialable(now, true, true, &local),
                DialStatus::Unavailable
            );
        });
    }

    /// Checks the order of dials across peer sets: a pair that several sets register is tried
    /// once, sets that change the candidates start again at the first, and sets that leave them
    /// as they were keep the position.
    #[test]
    fn test_dial_order_follows_the_candidates() {
        deterministic::Runner::default().start(|mut context| async move {
            let own = [(0, 1), (1, 1), (2, 2), (3, 3), (4, 3)];
            let mut record = registered(&own[..3]);
            let mut fail = |record: &mut Record<PublicKey, u8>, local: &Local<'_, u8>, id| {
                let pair = record.target(local).unwrap();
                assert_eq!(
                    record.reserve(&mut context, Duration::ZERO, id, pair.clone(), None),
                    ReserveResult::Reserved
                );
                assert!(record.release(id));
                pair
            };

            // Sets 0 and 1 register the same pair, which is tried once in each round.
            let local = Local::new(&own[..3], &[], |_, _| true);
            record.reorder(&local);
            let tried: Vec<_> = (0..4).map(|id| fail(&mut record, &local, id)).collect();
            assert_eq!(tried, [both(2), both(1), both(2), both(1)]);

            // Set 3 adds a pair, so the next dial starts again at the first candidate.
            assert_eq!(fail(&mut record, &local, 4), both(2));
            record.register(3, 3);
            let local = Local::new(&own[..4], &[], |_, _| true);
            record.reorder(&local);
            assert_eq!(fail(&mut record, &local, 5), both(3));

            // Set 4 repeats set 3, so the candidates and the position stay.
            record.register(4, 3);
            let local = Local::new(&own, &[], |_, _| true);
            record.reorder(&local);
            assert_eq!(record.target(&local), Some(both(2)));
        });
    }

    /// Checks that each registration that changes the candidates returns the next dial to the
    /// first, also when the next registration changes them back before a dial.
    ///
    /// ```text
    ///   sets 0, 1     candidates (2, 2) (1, 1)     the dial of (2, 2) fails, (1, 1) is next
    ///   set 2         candidates (1, 1) (2, 2)     (1, 1) is next as the first candidate
    ///   set 3         candidates (2, 2) (1, 1)     (2, 2) is next
    /// ```
    #[test]
    fn test_dial_order_restarts_at_each_registration_that_changes_it() {
        deterministic::Runner::default().start(|mut context| async move {
            // The dial of the preferred pair fails, so the older pair is next.
            let own = [(0, 1), (1, 2), (2, 1), (3, 2)];
            let local = Local::new(&own[..2], &[], |_, _| true);
            let mut record = registered(&own[..2]);
            record.reorder(&local);
            assert_eq!(record.target(&local), Some(both(2)));
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, both(2), None),
                ReserveResult::Reserved
            );
            assert!(record.release(0));
            assert_eq!(record.target(&local), Some(both(1)));

            // Set 2 prefers the older pair and set 3 the newer one again.
            for (sets, expected) in [(3, both(1)), (4, both(2))] {
                let (index, suite) = own[sets - 1];
                record.register(index, suite);
                let local = Local::new(&own[..sets], &[], |_, _| true);
                record.reorder(&local);
                assert_eq!(record.target(&local), Some(expected));
            }
        });
    }

    /// Checks that a connection whose own suite no tracked set registers is not dialed again on
    /// account of that suite: a node that no set names ranks any own suite with the first
    /// candidate, and the suite it last registered only chooses the key of a dial.
    #[test]
    fn test_link_under_an_unregistered_own_suite_is_not_replaced() {
        deterministic::Runner::default().start(|mut context| async move {
            // The local node is not named and last registered suite 5. The peer has suite 1.
            let last = [5];
            let local = Local::new(&[], &last, |_, _| true);
            let mut record = registered(&[(0, 1)]);
            let link = Pair {
                own: Some(7),
                peer: 1,
            };
            let interval = Duration::from_secs(1);
            assert_eq!(
                record.reserve(&mut context, interval, 0, link, None),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(7), ConnectResult::Session);
            assert_eq!(record.target(&local), None);
            let later = context.current() + interval;
            assert_eq!(
                record.dialable(later, true, true, &local),
                DialStatus::Unavailable
            );
            assert!(record.admitted(later, &local).is_empty());
        });
    }

    /// Checks that a listener decides once: a pair it admitted to replace the connection is
    /// reserved after the handshake under that decision, although a set registered meanwhile
    /// ranks it behind and a later claim with the same name was told nothing. The pair is
    /// refused under a decision taken after that set, and under the first decision once another
    /// connection took over in between. A pair admitted while connected is reserved as the
    /// connection if the old one closed.
    #[test]
    fn test_listener_decides_once() {
        deterministic::Runner::default().start(|mut context| async move {
            let interval = Duration::from_secs(1);
            let own = [(0, 1), (1, 2)];
            let later = [(0, 1), (1, 2), (2, 1)];
            let (local, ranked) = (
                Local::new(&own, &[], |_, _| true),
                Local::new(&later, &[], |_, _| true),
            );

            // Returns a record connected under (1, 1) whose candidates are (2, 2) then (1, 1),
            // after the cooldown.
            let connected = |context: &mut deterministic::Context| {
                let mut record = registered(&own);
                assert_eq!(
                    record.reserve(context, interval, 0, both(1), None),
                    ReserveResult::Reserved
                );
                assert_eq!(record.connect(1), ConnectResult::Session);
                record
            };
            let mut decided = connected(&mut context);
            let mut taken_over = connected(&mut context);
            let mut closed = connected(&mut context);
            context.sleep(interval).await;
            let now = context.current();
            let first = decided.decide(now, &local);
            assert_eq!(first.pairs, [(2, Some(2))]);
            for record in [&taken_over, &closed] {
                assert_eq!(record.decide(now, &local), first);
            }

            // Set 2 registers (1, 1) again, which ranks ahead of (2, 2) now. A second claim is
            // told nothing.
            for record in [&mut decided, &mut taken_over, &mut closed] {
                record.register(2, 1);
            }
            let second = decided.decide(now, &ranked);
            assert!(second.pairs.is_empty());

            // The handshake answered under the first decision is reserved and connects. One
            // answered under the second would not be.
            let mut refused = decided.clone();
            assert_eq!(
                refused.reserve(&mut context, interval, 1, both(2), Some(&second)),
                ReserveResult::Unavailable
            );
            assert_eq!(
                decided.reserve(&mut context, interval, 1, both(2), Some(&first)),
                ReserveResult::Reserved
            );
            assert_eq!(decided.connect(2), ConnectResult::Replacement);

            // A dialed replacement under (2, 2) takes over before the handshake completes.
            assert_eq!(
                taken_over.reserve(&mut context, interval, 1, both(2), None),
                ReserveResult::Reserved
            );
            assert_eq!(taken_over.connect(2), ConnectResult::Replacement);
            assert!(taken_over.release(0));
            context.sleep(interval).await;
            assert_eq!(
                taken_over.reserve(&mut context, interval, 2, both(2), Some(&first)),
                ReserveResult::Unavailable
            );

            // The connection closed before the handshake completed.
            assert!(closed.release(0));
            assert_eq!(
                closed.reserve(&mut context, interval, 1, both(2), Some(&first)),
                ReserveResult::Reserved
            );
            assert_eq!(closed.status(), Status::Reserved);
        });
    }
}
