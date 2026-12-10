use crate::{
    Ingress,
    authenticated::{
        dialing::{
            ConnectResult, Decision, DialStatus, Dialing, Local, Pair, ReserveResult, Slot, Status,
            Teardown,
        },
        discovery::types::Info,
    },
};
use commonware_cryptography::PublicKey;
use commonware_runtime::Clock;
use commonware_utils::SystemTimeExt;
use rand_core::Rng;
use std::time::{Duration, SystemTime};
use tracing::trace;

/// Represents information known about a peer's address.
#[derive(Clone, Debug)]
pub enum Address<C: PublicKey> {
    /// Peer address is not yet known.
    /// Can be upgraded to `Discovered`.
    Unknown,

    /// Peer is the local node.
    Myself(Info<C>),

    /// Address is provided during initialization.
    /// Can be upgraded to `Discovered`.
    Bootstrapper(Ingress),

    /// Discovered this peer's address from other peers.
    ///
    /// The `usize` indicates the number of times dialing this record has failed.
    Discovered(Info<C>, usize),
}

/// Represents a record of a peer's address and associated information.
#[derive(Clone, Debug)]
pub struct Record<C: PublicKey, S> {
    /// Address state of the peer.
    address: Address<C>,

    /// Suite each tracked peer set registers for the peer, oldest set first.
    suites: Vec<(u64, S)>,

    /// Suite of a bootstrapper while no tracked peer set names it: the suite of the latest set
    /// that named it, or its configured suite if no set has named it yet. A set that names the
    /// bootstrapper under another suite replaces it. A connection under the replaced suite
    /// stays until its replacement is installed ([Self::refresh]).
    fallback: Option<S>,

    /// The connection with the peer and the connection reserved to replace it.
    sessions: Sessions<S>,

    /// Number of primary peer sets this peer is part of.
    primary_sets: usize,

    /// Number of secondary peer sets this peer is part of.
    secondary_sets: usize,

    /// If `true`, the record should persist even if the peer is not part of any peer sets.
    persistent: bool,

    /// The earliest time we are willing to reserve this peer again.
    next_reservable_at: SystemTime,

    /// The earliest time we are willing to dial this peer.
    next_dial_at: SystemTime,
}

impl<C: PublicKey, S: Clone + PartialEq> Record<C, S> {
    /// Create a new record with an unknown address.
    pub const fn unknown() -> Self {
        Self {
            address: Address::Unknown,
            suites: Vec::new(),
            fallback: None,
            records: Vec::new(),
            dialing: Dialing::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: false,
            next_reservable_at: SystemTime::UNIX_EPOCH,
            next_dial_at: SystemTime::UNIX_EPOCH,
        }
    }

    /// Create a new record with the local node's information.
    pub const fn myself(info: Info<C>) -> Self {
        Self {
            address: Address::Myself(info),
            suites: Vec::new(),
            fallback: None,
            records: Vec::new(),
            dialing: Dialing::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: true,
            next_reservable_at: SystemTime::UNIX_EPOCH,
            next_dial_at: SystemTime::UNIX_EPOCH,
        }
    }

    /// Create a new record with a bootstrapper address. The bootstrapper is reached under `suite`
    /// until a tracked peer set first names it. After that it keeps the suite of the latest set
    /// that named it, also once that set is evicted.
    pub fn bootstrapper(ingress: impl Into<Ingress>, suite: S) -> Self {
        Self {
            address: Address::Bootstrapper(ingress.into()),
            suites: Vec::new(),
            fallback: Some(suite),
            dialing: Dialing::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: true,
            next_reservable_at: SystemTime::UNIX_EPOCH,
            next_dial_at: SystemTime::UNIX_EPOCH,
        }
    }

    /// Attempt to update the [Info] of a discovered peer.
    ///
    /// Returns true if the update was successful.
    pub fn update(&mut self, info: Info<C>) -> bool {
        match &self.address {
            Address::Myself(_) => false,
            Address::Unknown | Address::Bootstrapper(_) => {
                self.address = Address::Discovered(info, 0);
                true
            }
            Address::Discovered(prev, _) => {
                // Ensure the new info is more recent.
                let existing_ts = prev.timestamp;
                let incoming_ts = info.timestamp;
                if existing_ts >= incoming_ts {
                    let peer = info.public_key;
                    trace!(
                        ?peer,
                        ?existing_ts,
                        ?incoming_ts,
                        "peer discovery not updated"
                    );
                    return false;
                }
                self.address = Address::Discovered(info, 0);
                true
            }
        }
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
    /// it replaces admits no new connection, and a connection under it stays open until its
    /// replacement is installed ([Self::refresh]).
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

    /// Mark a connected connection stale if the peer is no longer accepted under its suite.
    fn refresh(&mut self) {
        let accepted = self.suites();
        if self.fallback.is_none() {
            self.dialing.invalidate(|suite| accepted.contains(suite));
        }
        self.records.retain(|(suite, _)| accepted.contains(suite));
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

    /// Return the pairs the peer may complete a handshake under at `now`, most preferred first:
    /// a suite the peer authenticates under with the own suite it must dial, or `None` for any
    /// key the local node holds.
    ///
    /// A peer without a connection may use any suite it is accepted under. A peer whose
    /// connection runs under another suite than the latest may use any suite preferred over it,
    /// to replace that connection.
    pub fn open(&self) -> Vec<S> {
        self.sessions.open(&self.suites()).to_vec()
    }

    /// Return the suites to start a handshake with the peer under at `now`, most preferred
    /// first.
    ///
    /// These are the suites [Self::open] lists. For a peer with a connection, nothing is
    /// admitted while [Self::cooling] is true: [Self::reserve] would turn the replacement down
    /// after the handshake, when its dialer may already have moved traffic to it.
    pub fn admitted(&self, now: SystemTime, local: &Local<'_, S>) -> Vec<(S, Option<S>)> {
        let suites = self.suites();
        if !matches!(self.status(), Status::Inert) && self.cooling(now) {
            return Vec::new();
        }
        self.sessions.open(&suites).to_vec()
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

    /// Attempt to reserve a connection with the peer under `pair` for reservation `id`: for a
    /// handshake the listener answered under `decision`, or for a dial if `decision` is `None`.
    ///
    /// Checks that the peer is not ourselves, that it is inert or that `suite` may replace its
    /// connection, and that `suite` does not have to wait for the cooldown ([Self::cooling]). On
    /// success, computes a jittered `next_dial_at` and sets `next_reservable_at` to
    /// `now + interval`.
    pub fn reserve(
        &mut self,
        context: &mut (impl Rng + Clock),
        interval: Duration,
        id: u64,
        pair: Pair<S>,
        decision: Option<&Decision<S>>,
    ) -> ReserveResult {
        if matches!(self.address, Address::Myself(_))
            || !self.sessions.reservable(&self.suites(), &suite)
        {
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

    /// Releases reservation `id`, taken by the dialer if `dialer` is `true` ([Dialing::release]).
    pub fn release(&mut self, id: u64, dialer: bool) -> bool {
        self.dialing.release(id, dialer)
    }

    /// Returns which connection reservation `id` holds ([Dialing::slot]).
    pub fn slot(&self, id: u64) -> Option<Slot> {
        self.dialing.slot(id)
    }

    /// Indicate that there was a dial failure for this peer using the given `ingress`, which is
    /// checked against the existing record to ensure that we correctly attribute the failure.
    pub fn dial_failure(&mut self, ingress: &Ingress) {
        if let Address::Discovered(info, fails) = &mut self.address
            && &info.ingress == ingress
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
        !matches!(self.address, Address::Myself(_))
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
    ) -> DialStatus {
        if !self.sessions.available(self.suite()) || !self.is_outbound_target() {
            return DialStatus::Unavailable;
        }
        let ingress = match &self.address {
            Address::Bootstrapper(ingress) => ingress,
            Address::Discovered(info, _) => &info.ingress,
            _ => return DialStatus::Unavailable,
        };
        if !ingress.is_valid(allow_private_ips, allow_dns) {
            return None;
        }
    }

    /// Returns `true` if this peer is acceptable (can accept an incoming connection from them).
    ///
    /// A peer is acceptable if:
    /// - The peer is eligible (in a peer set, not ourselves)
    /// - We are not already connected or reserved, or our connection is replaceable
    pub fn acceptable(&self) -> bool {
        self.eligible() && self.sessions.available(self.suite())
    }

    /// Return the ingress address of the peer, if known.
    pub const fn ingress(&self) -> Option<&Ingress> {
        match &self.address {
            Address::Unknown => None,
            Address::Myself(info) => Some(&info.ingress),
            Address::Bootstrapper(ingress) => Some(ingress),
            Address::Discovered(info, _) => Some(&info.ingress),
        }
    }

    /// Get the peer information if it is sharable. The information is considered sharable if it is
    /// known and we are connected to the peer.
    pub fn sharable(&self) -> Option<Info<C>> {
        match &self.address {
            Address::Unknown => None,
            Address::Myself(info) => Some(info),
            Address::Bootstrapper(_) => None,
            Address::Discovered(info, _) => (self.status() == Status::Active).then_some(info),
        }
        .cloned()
    }

    /// Returns `true` if we want to ask for updated peer information for this peer.
    ///
    /// - Returns `false` for `Myself` addresses.
    /// - Returns `true` for addresses for which we don't have peer info.
    /// - Returns `true` for addresses for which we do have peer info if-and-only-if we have failed to
    ///   dial at least `min_fails` times.
    pub fn want(&self, min_fails: usize) -> bool {
        match self.address {
            Address::Myself(_) => false,
            Address::Unknown | Address::Bootstrapper(_) => true,
            Address::Discovered(_, fails) => self.status() != Status::Active && fails >= min_fails,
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
            Address::Myself(_) => false,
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
    use std::net::SocketAddr;

    const NAMESPACE: &[u8] = b"test";

    // Helper function to create signed peer info for testing
    fn create_peer_info<S>(
        signer_seed: u64,
        socket: SocketAddr,
        timestamp: u64,
    ) -> Info<S::PublicKey>
    where
        S: commonware_cryptography::PrivateKey,
    {
        let signer = S::from_seed(signer_seed);
        types::Info::sign(
            signer.public_key(),
            NAMESPACE,
            socket,
            timestamp,
            |namespace, message| signer.sign(namespace, message),
        )
    }

    // Common test sockets
    fn test_socket() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 8080))
    }
    fn test_socket2() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 8081))
    }

    // Helper function to compare the contents of two Info instances
    fn peer_info_contents_are_equal<S: commonware_cryptography::PublicKey>(
        actual: &Info<S>,
        expected: &Info<S>,
    ) -> bool {
        actual.ingress == expected.ingress
            && actual.timestamp == expected.timestamp
            && actual.public_key == expected.public_key
            && actual.signature == expected.signature
    }

    // Helper function to compare an Option<&Info<S>> with a &Info<S>
    fn compare_optional_peer_info<S: commonware_cryptography::PublicKey>(
        actual_opt: Option<&Info<S>>,
        expected: &Info<S>,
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
        assert!(record.sharable().is_none());
        assert_eq!(record.status(), Status::Inert);
        assert!(record.want(0), "Should want info for unknown peer");
        assert!(record.deletable());
        assert!(!record.eligible());
    }

    #[test]
    fn test_myself_initial_state() {
        let my_info = create_peer_info::<PrivateKey>(0, test_socket(), 100);
        let record = Record::<PublicKey, ()>::myself(my_info.clone());
        assert!(
            matches!(&record.address, Address::Myself(info) if peer_info_contents_are_equal(info, &my_info))
        );
        assert_eq!(record.status(), Status::Inert);
        assert_eq!(record.primary_sets, 0);
        assert!(record.persistent);
        assert_eq!(record.ingress(), Some(&my_info.ingress));
        assert!(compare_optional_peer_info(
            record.sharable().as_ref(),
            &my_info
        ));
        assert_eq!(record.status(), Status::Inert);
        assert!(!record.want(0), "Should not want info for myself");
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
        assert!(record.sharable().is_none());
        assert_eq!(record.status(), Status::Inert);
        assert!(record.want(0), "Should want info for bootstrapper");
        assert!(!record.deletable());
        assert!(record.eligible());
    }

    #[test]
    fn test_unknown_to_discovered() {
        let socket = test_socket();
        let mut record = tracked();
        let peer_info = create_peer_info::<PrivateKey>(1, socket, 1000);

        assert!(record.update(peer_info.clone()));
        assert_eq!(record.ingress(), Some(&peer_info.ingress));
        assert!(
            matches!(&record.address, Address::Discovered(info, 0) if peer_info_contents_are_equal(info, &peer_info)),
            "Address should be Discovered with 0 failures"
        );
        assert!(record.sharable().is_none(), "Info not sharable yet");
        assert!(!record.persistent);
    }

    #[test]
    fn test_bootstrapper_to_discovered() {
        let socket = test_socket();
        let mut record = Record::<PublicKey, ()>::bootstrapper(socket, ());
        let peer_info = create_peer_info::<PrivateKey>(2, socket, 1000);

        assert!(record.persistent, "Should start as persistent");
        assert!(record.update(peer_info.clone()));
        assert_eq!(record.ingress(), Some(&peer_info.ingress));
        assert!(
            matches!(&record.address, Address::Discovered(info, 0) if peer_info_contents_are_equal(info, &peer_info)),
            "Address should be Discovered with 0 failures"
        );
        assert!(record.sharable().is_none());
        assert!(record.persistent, "Should remain persistent after update");
    }

    #[test]
    fn test_discovered_update_newer_timestamp() {
        let socket = test_socket();
        let mut record = tracked();
        let peer_info_old = create_peer_info::<PrivateKey>(3, socket, 1000);
        let peer_info_new = create_peer_info::<PrivateKey>(3, socket, 2000);

        assert!(record.update(peer_info_old));
        assert!(record.update(peer_info_new.clone()));

        assert_eq!(record.ingress(), Some(&peer_info_new.ingress));
        assert!(
            matches!(&record.address, Address::Discovered(info, 0) if peer_info_contents_are_equal(info, &peer_info_new)),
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

        assert!(record.update(peer_info_current.clone()));

        assert!(!record.update(peer_info_older));
        assert!(
            matches!(&record.address, Address::Discovered(info, 0) if peer_info_contents_are_equal(info, &peer_info_current)),
            "Address should not update with older info"
        );

        assert!(!record.update(peer_info_equal));
        assert!(
            matches!(&record.address, Address::Discovered(info, 0) if peer_info_contents_are_equal(info, &peer_info_current)),
            "Address should not update with equal timestamp info"
        );
    }

    #[test]
    fn test_update_myself() {
        let my_info = create_peer_info::<PrivateKey>(0, test_socket(), 100);
        let mut record_myself = Record::<_, ()>::myself(my_info.clone());
        let other_info = create_peer_info::<PrivateKey>(1, test_socket2(), 200);
        let newer_my_info = create_peer_info::<PrivateKey>(0, test_socket(), 300);

        // Cannot update Myself record with other info or newer self info
        assert!(!record_myself.update(other_info));
        assert!(!record_myself.update(newer_my_info));
        assert!(
            matches!(&record_myself.address, Address::Myself(info) if peer_info_contents_are_equal(info, &my_info)),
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

        assert!(record.update(peer_info_pk1_ts1000.clone()));
        assert!(
            matches!(&record.address, Address::Discovered(info, 0) if peer_info_contents_are_equal(info, &peer_info_pk1_ts1000))
        );

        // Update should succeed based on newer timestamp, even if PK differs (though context matters)
        assert!(
            record.update(peer_info_pk2_ts2000.clone()),
            "Update should succeed based on newer timestamp"
        );
        assert!(
            matches!(&record.address, Address::Discovered(info, 0) if peer_info_contents_are_equal(info, &peer_info_pk2_ts2000))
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
        assert!(record_disc.update(peer_info));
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
        let my_info = create_peer_info::<PrivateKey>(0, test_socket(), 100);
        let mut record_myself = Record::<_, ()>::myself(my_info);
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
        let my_info = create_peer_info::<PrivateKey>(0, test_socket(), 100);

        // Myself is not blockable
        let record_myself = Record::<_, ()>::myself(my_info);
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
        assert!(record_disc.update(peer_info));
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

            record.connect();
            assert_eq!(record.status(), Status::Active);

            assert_eq!(
                record.target(&local()),
                None,
                "Nothing to dial when Active under the only pair"
            );
            assert_eq!(record.status(), Status::Active);

            record.release(0, false);
            assert_eq!(record.status(), Status::Inert);

            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, pair(()), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.status(), Status::Reserved);
            record.release(0, false);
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

            record.connect();
            assert!(record.needs_teardown());

            record.release(0, false);
            assert!(!record.needs_teardown());
        });
    }

    #[test]
    #[should_panic]
    fn test_connect_when_not_reserved_panics_from_inert() {
        let mut record = tracked();
        record.connect(); // Should panic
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
        record.release(0, false);
    }

    #[test]
    fn test_sharable_logic() {
        deterministic::Runner::default().start(|mut context| async move {
            let socket = test_socket();
            let peer_info_data = create_peer_info::<PrivateKey>(12, socket, 100);

            // Unknown: Not sharable
            let record_unknown = tracked();
            assert!(record_unknown.sharable().is_none());

            // Myself: Sharable
            let record_myself = Record::<_, ()>::myself(peer_info_data.clone());
            assert!(compare_optional_peer_info(
                record_myself.sharable().as_ref(),
                &peer_info_data
            ));

            // Bootstrapper (no Info yet): Not sharable
            let record_boot = Record::<PublicKey, ()>::bootstrapper(socket, ());
            assert!(record_boot.sharable().is_none());

            // Discovered but not Active: Not sharable
            let mut record_disc = tracked();
            assert!(record_disc.update((), peer_info_data.clone()));
            assert!(record_disc.sharable(&()).is_none()); // Status Inert
            record_disc.reserve(&mut context, Duration::ZERO, 0, pair(()), None);
            assert!(record_disc.sharable(&()).is_none()); // Status Reserved

            // Discovered and Active: Sharable
            record_disc.connect();
            assert!(compare_optional_peer_info(
                record_disc.sharable().as_ref(),
                &peer_info_data
            ));

            // Released after Active: Not sharable
            record_disc.release(0, false);
            assert!(record_disc.sharable().is_none());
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
            record.connect();
            assert_eq!(record.status(), Status::Active);
            record.release(0, false);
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
        assert!(record.update(peer_info));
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
            assert!(tracked().want(min_fails));
            assert!(Record::<PublicKey, ()>::bootstrapper(socket, ()).want(min_fails));

            // Myself never wants info
            assert!(!Record::<_, ()>::myself(peer_info.clone()).want(min_fails));

            let mut record_disc = tracked();
            assert!(record_disc.update(peer_info));

            // Status Inert
            assert!(
                !record_disc.want(min_fails),
                "Should not want when fails=0 < min_fails"
            );
            record_disc.dial_failure(&ingress); // fails = 1
            assert!(
                !record_disc.want(min_fails),
                "Should not want when fails=1 < min_fails"
            );
            record_disc.dial_failure(&ingress); // fails = 2
            assert!(
                record_disc.want(min_fails),
                "Should want when fails=2 >= min_fails"
            );

            // Status Reserved
            record_disc.reserve(&mut context, Duration::ZERO, 0, pair(()), None);
            assert!(
                record_disc.want(min_fails),
                "Should still want when Reserved and fails >= min_fails"
            );

            // Status Active
            record_disc.connect();
            assert!(!record_disc.want(min_fails), "Should not want when Active");

            // Status Inert again (after release)
            record_disc.release(0, false);
            assert!(record_disc.want(min_fails));

            // Reset failures
            record_disc.dial_success(); // Reset failures
            assert!(
                !record_disc.want(min_fails),
                "Should not want when Inert and fails=0"
            );
            record_disc.dial_failure(&ingress); // fails = 1
            assert!(!record_disc.want(min_fails));
            record_disc.dial_failure(&ingress); // fails = 2
            assert!(record_disc.want(min_fails));
        });
    }

    #[test]
    fn test_deletable_logic_detailed() {
        deterministic::Runner::default().start(|mut context| async move {
            let peer_info = create_peer_info::<PrivateKey>(14, test_socket(), 100);

            // Persistent records are never deletable regardless of sets count
            assert!(!Record::<_, ()>::myself(peer_info.clone()).deletable());
            assert!(!Record::<PublicKey, ()>::bootstrapper(test_socket(), ()).deletable());
            let mut record_pers = Record::<PublicKey, ()>::bootstrapper(test_socket(), ());
            assert!(record_pers.update(peer_info));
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

            record.connect(); // status = Active
            assert!(!record.deletable()); // status != Inert

            record.release(0, false); // status = Inert
            assert!(!record.deletable()); // primary_sets != 0

            record.decrement_primary(); // primary_sets = 0
            assert!(record.deletable()); // primary_sets = 0, !persistent, Inert
        });
    }

    #[test]
    fn test_eligible_logic() {
        let peer_info = create_peer_info::<PrivateKey>(16, test_socket(), 100);

        // Myself is never eligible
        assert!(!Record::<_, ()>::myself(peer_info.clone()).eligible());

        // Persistent records (Bootstrapper) are allowed even with sets=0
        assert!(Record::<PublicKey, ()>::bootstrapper(test_socket(), ()).eligible());
        let mut record_pers = Record::<PublicKey, ()>::bootstrapper(test_socket(), ());
        assert!(record_pers.update(peer_info.clone()));
        assert!(record_pers.eligible());

        // Non-persistent records (Unknown, Discovered) require sets > 0
        let mut record_unknown = tracked();
        assert!(!record_unknown.eligible()); // primary_sets = 0, !persistent
        record_unknown.increment_primary(); // primary_sets = 1
        assert!(record_unknown.eligible()); // primary_sets > 0
        record_unknown.decrement_primary(); // primary_sets = 0
        assert!(!record_unknown.eligible());

        let mut record_disc = tracked();
        assert!(record_disc.update(peer_info));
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
            record.release(0, false);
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
            assert!(!record.release(1, false));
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
            record.release(0, false);
            assert_eq!(
                record.reserve(&mut context, Duration::MAX, 0, pair(()), None),
                ReserveResult::RateLimited
            );
        });
    }
}
