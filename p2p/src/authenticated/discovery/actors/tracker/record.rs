use crate::{
    Ingress,
    authenticated::{
        dialing::{ConnectResult, DialStatus, ReserveResult, Sessions, Slot, Status, Teardown},
        discovery::types::Info,
    },
};
use commonware_cryptography::{PublicKey, Verifier};
use commonware_runtime::Clock;
use commonware_utils::SystemTimeExt;
use rand_core::Rng;
use std::time::{Duration, SystemTime};
use tracing::trace;

/// Represents information known about a peer's address.
#[derive(Clone, Debug)]
pub enum Address<C: PublicKey, S, G> {
    /// Peer address is not yet known.
    /// Can be upgraded to `Discovered`.
    Unknown,

    /// Peer is the local node.
    ///
    /// Holds the local record for each suite it was requested under, or `None` where the
    /// handshake gives no record that verifies under that suite.
    Myself(Vec<(S, Option<Info<C, G>>)>),

    /// Address is provided during initialization.
    /// Can be upgraded to `Discovered`.
    Bootstrapper(Ingress),

    /// Discovered this peer's address from other peers.
    ///
    /// Holds the newest record verified under each suite, at least one and at most one per suite,
    /// each under a suite the peer is accepted under. The `usize` indicates the number of times
    /// dialing the peer at its [dialed](Record::discovered) record has failed.
    Discovered(Vec<(S, Info<C, G>)>, usize),
}

/// Represents a record of a peer's address and associated information.
#[derive(Clone, Debug)]
pub struct Record<C: PublicKey, S, G = <C as Verifier>::Signature> {
    /// Address state of the peer.
    address: Address<C, S, G>,

    /// Suite each tracked peer set registers for the peer, oldest set first.
    suites: Vec<(u64, S)>,

    /// Suite of a bootstrapper while no tracked peer set names it, if its name gives one and no
    /// peer set has refuted it ([Self::refute]).
    fallback: Option<S>,

    /// Address a bootstrapper is configured with, dialed while no record of it is held.
    configured: Option<Ingress>,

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

impl<C: PublicKey, S: Clone + PartialEq, G: Clone> Record<C, S, G> {
    /// Create a new record with an unknown address.
    pub const fn unknown() -> Self {
        Self {
            address: Address::Unknown,
            suites: Vec::new(),
            fallback: None,
            configured: None,
            sessions: Sessions::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: false,
            next_reservable_at: SystemTime::UNIX_EPOCH,
            next_dial_at: SystemTime::UNIX_EPOCH,
        }
    }

    /// Create a new record for the local node.
    pub const fn myself() -> Self {
        Self {
            address: Address::Myself(Vec::new()),
            suites: Vec::new(),
            fallback: None,
            configured: None,
            sessions: Sessions::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: true,
            next_reservable_at: SystemTime::UNIX_EPOCH,
            next_dial_at: SystemTime::UNIX_EPOCH,
        }
    }

    /// Create a new record with a bootstrapper address. The bootstrapper is reached under `suite`
    /// while no tracked peer set names it, and not at all while there is no `suite`.
    pub fn bootstrapper(ingress: impl Into<Ingress>, suite: Option<S>) -> Self {
        let ingress = ingress.into();
        Self {
            address: Address::Bootstrapper(ingress.clone()),
            suites: Vec::new(),
            fallback: suite,
            configured: Some(ingress),
            sessions: Sessions::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: true,
            next_reservable_at: SystemTime::UNIX_EPOCH,
            next_dial_at: SystemTime::UNIX_EPOCH,
        }
    }

    /// Attempt to update the [Info] of a discovered peer with `info`, verified under `suite`.
    ///
    /// The record keeps `info` if the peer is accepted under `suite` and `info` is strictly newer
    /// than the one held under `suite`. The count of failed dials restarts only if the peer is
    /// then dialed at another record ([Self::discovered]). Returns true if the update was
    /// successful.
    pub fn update(&mut self, suite: S, info: Info<C, G>) -> bool {
        if !self.accepts(&suite) {
            let peer = info.public_key;
            trace!(?peer, "peer discovery under a suite no longer accepted");
            return false;
        }
        self.redial(|record| record.store(suite, info))
    }

    /// Stores `info` under `suite` if it is strictly newer than the record held under `suite`.
    fn store(&mut self, suite: S, info: Info<C, G>) -> bool {
        match &mut self.address {
            Address::Myself(_) => false,
            Address::Unknown | Address::Bootstrapper(_) => {
                self.address = Address::Discovered(vec![(suite, info)], 0);
                true
            }
            Address::Discovered(records, _) => {
                match records.iter_mut().find(|(held, _)| *held == suite) {
                    // Ensure the new info is more recent.
                    Some((_, prev)) => {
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
                        *prev = info;
                    }
                    None => records.push((suite, info)),
                }
                true
            }
        }
    }

    /// Applies `change`, then restarts the count of failed dials if the peer is dialed at another
    /// record ([Self::discovered]) than before. Failed dials count against the record dialed, so a
    /// change that leaves it leaves the count.
    fn redial<T>(&mut self, change: impl FnOnce(&mut Self) -> T) -> T {
        let dialed = self.dialed();
        let result = change(self);
        if self.dialed() != dialed
            && let Address::Discovered(_, fails) = &mut self.address
        {
            *fails = 0;
        }
        result
    }

    /// Returns the address and timestamp of the record the peer is dialed at, if discovered.
    fn dialed(&self) -> Option<(Ingress, u64)> {
        self.discovered()
            .map(|info| (info.ingress.clone(), info.timestamp))
    }

    /// Returns the local record held for `suite`, or signs one with `attest` and holds it if none
    /// is held. Returns `None` for any other peer.
    pub fn attested(
        &mut self,
        suite: &S,
        attest: impl FnOnce() -> Option<Info<C, G>>,
    ) -> Option<Info<C, G>> {
        let Address::Myself(attested) = &mut self.address else {
            return None;
        };
        if let Some((_, info)) = attested.iter().find(|(held, _)| held == suite) {
            return info.clone();
        }
        let info = attest();
        attested.push((suite.clone(), info.clone()));
        info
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

    /// Drops the bootstrapper suite for good unless `suite`, which a peer set registers for the
    /// peer, is known to give the peer the same key: the two are equal, or `keyed` holds for
    /// both, so that each gives the peer the key its name is.
    ///
    /// The bootstrapper suite follows from the name alone, so it can take a label for a key.
    pub fn refute(&mut self, suite: &S, keyed: impl Fn(&S) -> bool) {
        let same = |fallback: &S| fallback == suite || (keyed(fallback) && keyed(suite));
        if self
            .fallback
            .as_ref()
            .is_some_and(|fallback| !same(fallback))
        {
            self.fallback = None;
        }
    }

    /// Record the suite that peer set `index` registers for the peer.
    ///
    /// Peer sets must be registered in increasing order of `index`.
    pub fn register(&mut self, index: u64, suite: S) {
        self.redial(|record| {
            record.suites.push((index, suite));
            record.refresh();
        });
    }

    /// Forget the suite that peer set `index` registered for the peer.
    pub fn unregister(&mut self, index: u64) {
        self.redial(|record| {
            record.suites.retain(|(registered, _)| *registered != index);
            record.refresh();
        });
    }

    /// Mark a reserved or active connection stale, and drop a record, if the peer is no longer
    /// accepted under its suite.
    fn refresh(&mut self) {
        let accepted = self.suites();
        self.sessions.invalidate(|suite| accepted.contains(suite));
        match &mut self.address {
            Address::Myself(attested) => attested.retain(|(suite, _)| accepted.contains(suite)),
            Address::Discovered(records, _) => {
                records.retain(|(suite, _)| accepted.contains(suite));
                if records.is_empty() {
                    self.address = self
                        .configured
                        .clone()
                        .map_or(Address::Unknown, Address::Bootstrapper);
                }
            }
            Address::Unknown | Address::Bootstrapper(_) => {}
        }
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

    /// Return the suite to dial the peer under: the one its latest peer set registers, or the
    /// bootstrapper suite if no tracked peer set names it.
    pub fn suite(&self) -> Option<&S> {
        self.suites
            .last()
            .map(|(_, suite)| suite)
            .or(self.fallback.as_ref())
    }

    /// Return the suites to accept the peer under: each one a tracked peer set registers, from
    /// the latest set to the oldest, or the bootstrapper suite if no tracked peer set names it.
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
        self.sessions.status()
    }

    /// Return the suites a new connection with the peer may run under, most preferred first.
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
    /// These are the suites [Self::open] lists. For a peer with a connection, a suite that
    /// [Self::cooling] makes wait is left out: [Self::reserve] could turn the replacement down
    /// after the handshake, when its dialer may already have moved traffic to it.
    pub fn admitted(&self, now: SystemTime) -> Vec<S> {
        let suites = self.suites();
        let open = self.sessions.open(&suites);
        if matches!(self.status(), Status::Inert) || now >= self.next_reservable_at {
            return open.to_vec();
        }

        // Both lists start at the most preferred suite, so the shorter one holds the suites
        // that are in both.
        let preferred = self.sessions.preferred(&suites);
        open[..open.len().min(preferred.len())].to_vec()
    }

    /// Returns `true` if a reservation under `suite` must wait at `now` for the cooldown of the
    /// peer's last reservation. A suite preferred over the suite of that reservation does not
    /// wait, as [Sessions::preferred] describes.
    pub fn cooling(&self, now: SystemTime, suite: &S) -> bool {
        now < self.next_reservable_at && !self.sessions.preferred(&self.suites()).contains(suite)
    }

    /// Whether this peer should be dialed outbound (primary or persistent peers).
    pub const fn is_outbound_target(&self) -> bool {
        self.primary_sets > 0 || self.persistent
    }

    /// Attempt to reserve a connection with the peer under `suite` for reservation `id`.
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
        suite: S,
    ) -> ReserveResult {
        if matches!(self.address, Address::Myself(_))
            || !self.sessions.reservable(&self.suites(), &suite)
        {
            return ReserveResult::Unavailable;
        }
        let now = context.current();
        if self.cooling(now, &suite) {
            return ReserveResult::RateLimited;
        }
        self.sessions.reserve(id, suite);
        self.next_reservable_at = now.saturating_add_ext(interval);
        self.next_dial_at = self.next_reservable_at.add_jittered(context, interval / 2);
        ReserveResult::Reserved
    }

    /// Marks the reserved connection as connected.
    ///
    /// The peer must have the status [Status::Reserved], or the status [Status::Active] with a
    /// reserved replacement.
    ///
    /// Returns [ConnectResult::Rejected] if the reservation was invalidated.
    pub fn connect(&mut self) -> ConnectResult {
        self.sessions.connect()
    }

    /// Releases reservation `id`.
    ///
    /// Returns `true` if this released the peer's connection, and `false` if it released a
    /// replacement. A replacement left behind becomes the peer's connection.
    pub fn release(&mut self, id: u64) -> bool {
        self.sessions.release(id)
    }

    /// Returns which connection reservation `id` holds, or `None` if the peer does not hold it.
    pub fn slot(&self, id: u64) -> Option<Slot> {
        self.sessions.slot(id)
    }

    /// Indicate that there was a dial failure for this peer using the given `ingress`, which is
    /// checked against the existing record to ensure that we correctly attribute the failure.
    pub fn dial_failure(&mut self, ingress: &Ingress) {
        let dialed = self
            .discovered()
            .is_some_and(|info| &info.ingress == ingress);
        if let Address::Discovered(_, fails) = &mut self.address
            && dialed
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
        self.sessions.teardown(self.eligible())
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
        // A bootstrapper whose name gives no suite has none to dial under until a tracked peer
        // set names it.
        let suite = self.suite();
        if suite.is_none() || !self.sessions.available(suite) || !self.is_outbound_target() {
            return DialStatus::Unavailable;
        }
        let ingress = match (&self.address, self.discovered()) {
            (Address::Bootstrapper(ingress), _) => ingress,
            (_, Some(info)) => &info.ingress,
            _ => return DialStatus::Unavailable,
        };
        if !ingress.is_valid(allow_private_ips, allow_dns) {
            return DialStatus::Unavailable;
        }

        // A dial runs under the first suite. It waits for the last reservation unless that
        // suite is preferred over the suite of that reservation.
        if self.next_dial_at > now && self.sessions.preferred(&self.suites()).is_empty() {
            DialStatus::After(self.next_dial_at)
        } else {
            DialStatus::Now
        }
    }

    /// Returns `true` if this peer is acceptable (can accept an incoming connection from them).
    ///
    /// A peer is acceptable if:
    /// - The peer is eligible (in a peer set, not ourselves)
    /// - It has a suite to be accepted under
    /// - We are not already connected or reserved, or our connection is replaceable
    pub fn acceptable(&self) -> bool {
        let suite = self.suite();
        suite.is_some() && self.eligible() && self.sessions.available(suite)
    }

    /// Return the address to dial the peer at, if known.
    pub fn ingress(&self) -> Option<&Ingress> {
        match &self.address {
            Address::Unknown | Address::Myself(_) => None,
            Address::Bootstrapper(ingress) => Some(ingress),
            Address::Discovered(..) => self.discovered().map(|info| &info.ingress),
        }
    }

    /// Returns the discovered record the peer is dialed at: the one held under the suite the peer
    /// is dialed under, or else the newest one held. A record verified under an older suite thus
    /// never displaces one verified under the latest.
    pub fn discovered(&self) -> Option<&Info<C, G>> {
        let Address::Discovered(records, _) = &self.address else {
            return None;
        };
        let suite = self.suite();
        records
            .iter()
            .find(|(held, _)| Some(held) == suite)
            .or_else(|| records.iter().max_by_key(|(_, info)| info.timestamp))
            .map(|(_, info)| info)
    }

    /// Get the peer information verified under `suite` if it is sharable. The information is
    /// considered sharable if it is known and we are connected to the peer, or if it is the local
    /// node's.
    ///
    /// A record is shared for a suite only if it is held under that suite.
    pub fn sharable(&self, suite: &S) -> Option<Info<C, G>> {
        let info = match &self.address {
            Address::Unknown | Address::Bootstrapper(_) => None,
            Address::Myself(attested) => attested
                .iter()
                .find(|(held, _)| held == suite)
                .and_then(|(_, info)| info.as_ref()),
            Address::Discovered(records, _) => records
                .iter()
                .find(|(held, _)| held == suite)
                .filter(|_| self.status() == Status::Active)
                .map(|(_, info)| info),
        };
        info.cloned()
    }

    /// Returns `true` if we want to ask for updated peer information for this peer, for a peer set
    /// that registers `suite` for it.
    ///
    /// - Returns `false` for `Myself` addresses.
    /// - Returns `true` for addresses for which we don't have peer info, or none verified under
    ///   `suite`.
    /// - Returns `true` if the peer info held under `suite` is older than the newest held. A node
    ///   signs all its records with the one timestamp it takes when it starts, so an older one
    ///   means the peer attested again since.
    /// - Returns `true` for addresses for which we do have peer info under `suite` if-and-only-if
    ///   we are not connected and have failed to dial at least `min_fails` times.
    pub fn want(&self, suite: &S, min_fails: usize) -> bool {
        match &self.address {
            Address::Myself(_) => false,
            Address::Unknown | Address::Bootstrapper(_) => true,
            Address::Discovered(records, fails) => {
                let newest = records.iter().map(|(_, info)| info.timestamp).max();
                records
                    .iter()
                    .find(|(held, _)| held == suite)
                    .is_none_or(|(_, info)| Some(info.timestamp) < newest)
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
    use rstest::rstest;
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
        assert!(record.sharable(&()).is_none());
        assert_eq!(record.status(), Status::Inert);
        assert!(record.want(&(), 0), "Should want info for unknown peer");
        assert!(record.deletable());
        assert!(!record.eligible());
    }

    #[test]
    fn test_myself_initial_state() {
        let record = Record::<PublicKey, ()>::myself();
        assert!(matches!(&record.address, Address::Myself(attested) if attested.is_empty()));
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
        let record = Record::<PublicKey, ()>::bootstrapper(socket, Some(()));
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
        assert_eq!(record.ingress(), Some(&peer_info.ingress));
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
        let mut record = Record::<PublicKey, ()>::bootstrapper(socket, Some(()));
        let peer_info = create_peer_info::<PrivateKey>(2, socket, 1000);

        assert!(record.persistent, "Should start as persistent");
        assert!(record.update((), peer_info.clone()));
        assert_eq!(record.ingress(), Some(&peer_info.ingress));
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

        assert_eq!(record.ingress(), Some(&peer_info_new.ingress));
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

    /// Checks that a record is kept per suite while a tracked set registers that suite, and that
    /// a bootstrapper whose records are all dropped is dialed at its configured address again.
    #[test]
    fn test_records_follow_their_suites() {
        let configured = Ingress::Socket(test_socket());
        let mut record = Record::<PublicKey, u8>::bootstrapper(test_socket(), Some(0));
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
        record.unregister(1);
        assert!(!record.update(2, new));
        assert!(compare_optional_peer_info(record.discovered(), &old));

        // With no record left, the bootstrapper is dialed at its configured address again.
        record.unregister(0);
        assert!(
            matches!(&record.address, Address::Bootstrapper(ingress) if *ingress == configured)
        );
        assert_eq!(record.ingress(), Some(&configured));
    }

    /// Checks that a bootstrapper whose name gives no suite is neither dialed nor accepted until a
    /// tracked set names it, is then dialed at its configured address under that set's suite, and
    /// is unreachable again once that set is evicted.
    #[test]
    fn test_bootstrapper_without_a_suite_waits_for_a_peer_set() {
        let configured = Ingress::Socket(test_socket());
        let now = SystemTime::UNIX_EPOCH;
        let mut record = Record::<PublicKey, u8>::bootstrapper(test_socket(), None);
        assert!(record.suite().is_none());
        assert!(record.suites().is_empty());
        assert!(record.admitted(now).is_empty());
        assert!(!record.acceptable());
        assert_eq!(record.dialable(now, true, true), DialStatus::Unavailable);

        // A tracked set names it.
        record.register(0, 7);
        assert_eq!(record.suite(), Some(&7));
        assert_eq!(record.admitted(now), [7]);
        assert!(record.acceptable());
        assert_eq!(record.dialable(now, true, true), DialStatus::Now);
        assert_eq!(record.ingress(), Some(&configured));

        // Its record is dialed while the set is tracked, and dropped with the set.
        let info = create_peer_info::<PrivateKey>(1, test_socket2(), 100);
        assert!(record.update(7, info.clone()));
        assert_eq!(record.ingress(), Some(&info.ingress));
        record.unregister(0);
        assert!(record.admitted(now).is_empty());
        assert!(!record.acceptable());
        assert_eq!(record.dialable(now, true, true), DialStatus::Unavailable);
        assert_eq!(record.ingress(), Some(&configured));
        assert!(record.persistent);
    }

    /// Checks that failed dials keep counting while records arrive that the peer is not dialed at,
    /// and restart once the peer is dialed at another record.
    #[test]
    fn test_failed_dials_count_against_the_dialed_record() {
        let mut record = Record::<PublicKey, u8>::unknown();
        record.register(0, 1);
        record.register(1, 2);
        let dialed = create_peer_info::<PrivateKey>(1, test_socket(), 100);
        let ingress = dialed.ingress.clone();
        assert!(record.update(2, dialed));
        record.dial_failure(&ingress);
        record.dial_failure(&ingress);
        assert!(record.want(&2, 2));

        // A newer record under the older suite is not dialed, so the count stands.
        let older_suite = create_peer_info::<PrivateKey>(1, test_socket2(), 200);
        assert!(record.update(1, older_suite));
        assert!(matches!(&record.address, Address::Discovered(_, 2)));
        assert!(record.want(&2, 2));

        // A newer record under the suite the peer is dialed under restarts it.
        let newer = create_peer_info::<PrivateKey>(1, test_socket(), 300);
        assert!(record.update(2, newer));
        assert!(matches!(&record.address, Address::Discovered(_, 0)));
        assert!(!record.want(&2, 2));
    }

    /// Checks when a peer set drops the suite that follows from a bootstrapper's name. Even
    /// suites name the peer by its key. The suite stays if the set registers it, or if both
    /// suites name the peer by its key. Otherwise it is dropped, and the bootstrapper has no
    /// suite once the set is evicted.
    #[rstest]
    #[case::same(2, 2, true)]
    #[case::both_keyed(2, 4, true)]
    #[case::label(2, 1, false)]
    #[case::same_label(1, 1, true)]
    #[case::other_label(1, 3, false)]
    #[case::keyed_after_label(1, 2, false)]
    fn test_peer_set_refutes_the_bootstrapper_suite(
        #[case] named: u8,
        #[case] registered: u8,
        #[case] kept: bool,
    ) {
        let mut record = Record::<PublicKey, u8>::bootstrapper(test_socket(), Some(named));
        assert_eq!(record.suites(), [named]);

        // While the set is tracked, its suite alone is accepted.
        record.refute(&registered, |suite| suite.is_multiple_of(2));
        record.register(0, registered);
        assert_eq!(record.suites(), [registered]);

        // Once it is evicted, the bootstrapper suite is accepted again only if it was kept.
        record.unregister(0);
        assert_eq!(record.suite(), kept.then_some(&named));
        assert_eq!(record.suites(), Vec::from_iter(kept.then_some(named)));
    }

    /// Checks that the count of failed dials restarts when registering or evicting a set changes
    /// the record the peer is dialed at.
    #[test]
    fn test_failed_dials_restart_when_the_dialed_record_changes() {
        let mut record = Record::<PublicKey, u8>::unknown();
        record.register(0, 1);
        record.register(1, 2);
        let first = create_peer_info::<PrivateKey>(1, test_socket(), 100);
        let second = create_peer_info::<PrivateKey>(1, test_socket2(), 100);
        assert!(record.update(1, first.clone()));
        assert!(record.update(2, second.clone()));

        // The peer is dialed at the record of the latest suite until that fails twice.
        assert_eq!(record.ingress(), Some(&second.ingress));
        record.dial_failure(&second.ingress);
        record.dial_failure(&second.ingress);
        assert!(matches!(&record.address, Address::Discovered(_, 2)));

        // A set that registers the other suite makes the other record dialed, and the count
        // starts again.
        record.register(2, 1);
        assert_eq!(record.ingress(), Some(&first.ingress));
        assert!(matches!(&record.address, Address::Discovered(_, 0)));

        // Evicting that set dials the first record again, and the count starts again.
        record.dial_failure(&first.ingress);
        assert!(matches!(&record.address, Address::Discovered(_, 1)));
        record.unregister(2);
        assert_eq!(record.ingress(), Some(&second.ingress));
        assert!(matches!(&record.address, Address::Discovered(_, 0)));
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
            matches!(&record_myself.address, Address::Myself(attested) if attested.is_empty()),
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
        let mut record_boot = Record::<PublicKey, ()>::bootstrapper(test_socket(), Some(()));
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
        let mut record = Record::<PublicKey, ()>::unknown();
        assert_eq!(record.primary_sets, 0);
        record.decrement_primary(); // Panics
    }

    #[test]
    fn test_is_blockable() {
        // Myself is not blockable
        let record_myself = Record::<PublicKey, ()>::myself();
        assert!(!record_myself.is_blockable());

        // Bootstrapper is blockable
        let record_boot = Record::<PublicKey, ()>::bootstrapper(test_socket(), Some(()));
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
            let mut record = Record::<PublicKey, ()>::unknown();

            assert_eq!(record.status(), Status::Inert);
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, ()),
                ReserveResult::Reserved
            );
            assert_eq!(record.status(), Status::Reserved);

            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, ()),
                ReserveResult::Unavailable,
                "Cannot re-reserve when Reserved"
            );
            assert_eq!(record.status(), Status::Reserved);

            record.connect();
            assert_eq!(record.status(), Status::Active);

            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, ()),
                ReserveResult::Unavailable,
                "Cannot reserve when Active"
            );
            assert_eq!(record.status(), Status::Active);

            record.release(0);
            assert_eq!(record.status(), Status::Inert);

            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, ()),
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
            let mut record = Record::<PublicKey, ()>::unknown();
            record.increment_primary();

            assert!(!record.needs_teardown());
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, ()),
                ReserveResult::Reserved
            );
            assert!(!record.needs_teardown());

            record.decrement_primary();
            assert!(record.needs_teardown());

            record.connect();
            assert!(record.needs_teardown());

            record.release(0);
            assert!(!record.needs_teardown());
        });
    }

    #[test]
    #[should_panic]
    fn test_connect_when_not_reserved_panics_from_inert() {
        let mut record = Record::<PublicKey, ()>::unknown();
        record.connect(); // Should panic
    }

    #[test]
    #[should_panic]
    fn test_connect_when_active_panics() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<PublicKey, ()>::unknown();
            record.reserve(&mut context, Duration::ZERO, 0, ());
            record.connect();
            record.connect(); // Should panic
        });
    }

    #[test]
    #[should_panic]
    fn test_release_when_inert_panics() {
        let mut record = Record::<PublicKey, ()>::unknown();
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

            // Myself: Sharable once attested for the suite
            let mut record_myself = Record::<PublicKey, ()>::myself();
            assert!(record_myself.sharable(&()).is_none());
            record_myself.attested(&(), || Some(peer_info_data.clone()));
            assert!(compare_optional_peer_info(
                record_myself.sharable(&()).as_ref(),
                &peer_info_data
            ));

            // Bootstrapper (no Info yet): Not sharable
            let record_boot = Record::<PublicKey, ()>::bootstrapper(socket, Some(()));
            assert!(record_boot.sharable(&()).is_none());

            // Discovered but not Active: Not sharable
            let mut record_disc = tracked();
            assert!(record_disc.update((), peer_info_data.clone()));
            assert!(record_disc.sharable(&()).is_none()); // Status Inert
            record_disc.reserve(&mut context, Duration::ZERO, 0, ());
            assert!(record_disc.sharable(&()).is_none()); // Status Reserved

            // Discovered and Active: Sharable
            record_disc.connect();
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
            let mut record = Record::<PublicKey, ()>::unknown();
            assert_eq!(record.status(), Status::Inert);
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, ()),
                ReserveResult::Reserved
            );
            assert_eq!(record.status(), Status::Reserved);
            record.connect();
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
            assert!(Record::<PublicKey, ()>::bootstrapper(socket, Some(())).want(&(), min_fails));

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
            record_disc.reserve(&mut context, Duration::ZERO, 0, ());
            assert!(
                record_disc.want(&(), min_fails),
                "Should still want when Reserved and fails >= min_fails"
            );

            // Status Active
            record_disc.connect();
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
            assert!(!Record::<PublicKey, ()>::bootstrapper(test_socket(), Some(())).deletable());
            let mut record_pers = Record::<PublicKey, ()>::bootstrapper(test_socket(), Some(()));
            assert!(record_pers.update((), peer_info));
            assert!(!record_pers.deletable());

            // Non-persistent records depend on sets count and status
            let mut record = tracked(); // Not persistent
            assert_eq!(record.primary_sets, 0);
            assert_eq!(record.status(), Status::Inert);
            assert!(record.deletable()); // primary_sets = 0, !persistent, Inert

            record.increment_primary(); // primary_sets = 1
            assert!(!record.deletable()); // primary_sets != 0

            record.reserve(&mut context, Duration::ZERO, 0, ()); // status = Reserved
            assert!(!record.deletable()); // status != Inert

            record.connect(); // status = Active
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
        assert!(Record::<PublicKey, ()>::bootstrapper(test_socket(), Some(())).eligible());
        let mut record_pers = Record::<PublicKey, ()>::bootstrapper(test_socket(), Some(()));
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

    /// Checks the rule of [Record::cooling]. After a reservation, a preferred suite reserves at
    /// once and the peer is dialable under it. The reserved suite, every suite below it, and a
    /// suite the peer is not accepted under wait. A suite the peer is no longer accepted under
    /// holds no accepted suite back.
    #[test]
    fn test_preferred_suite_skips_the_cooldown() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<PublicKey, u8>::bootstrapper(test_socket(), Some(0));
            for (index, suite) in [(0, 1), (1, 2), (2, 3)] {
                record.register(index, suite);
            }
            let interval = Duration::from_secs(5);
            let now = context.current();

            // A reservation under the middle suite holds back itself and the older suite.
            assert_eq!(
                record.reserve(&mut context, interval, 0, 2),
                ReserveResult::Reserved
            );
            record.release(0);
            assert!(record.cooling(now, &1));
            assert!(record.cooling(now, &2));
            assert!(!record.cooling(now, &3));
            assert!(record.cooling(now, &4));
            for suite in [1, 2] {
                assert_eq!(
                    record.reserve(&mut context, interval, 1, suite),
                    ReserveResult::RateLimited
                );
            }
            assert_eq!(record.dialable(now, true, true), DialStatus::Now);

            // The latest suite reserves at once. Every suite then waits.
            assert_eq!(
                record.reserve(&mut context, interval, 1, 3),
                ReserveResult::Reserved
            );
            record.release(1);
            for suite in [1, 2, 3] {
                assert_eq!(
                    record.reserve(&mut context, interval, 2, suite),
                    ReserveResult::RateLimited
                );
            }
            assert!(matches!(
                record.dialable(now, true, true),
                DialStatus::After(_)
            ));

            // Once the reserved suite is no longer accepted, the remaining suites reserve.
            record.unregister(2);
            assert!(!record.cooling(now, &1));
            assert_eq!(record.dialable(now, true, true), DialStatus::Now);
            assert_eq!(
                record.reserve(&mut context, interval, 2, 2),
                ReserveResult::Reserved
            );
        });
    }

    /// Checks which suites a peer with a connection is admitted under within the cooldown: none
    /// while a replacement is reserved, and afterwards those preferred over both its connection
    /// and its last reservation.
    #[test]
    fn test_admitted_within_the_cooldown() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<PublicKey, u8>::bootstrapper(test_socket(), Some(0));
            for (index, suite) in [(0, 1), (1, 2), (2, 3)] {
                record.register(index, suite);
            }
            let interval = Duration::from_secs(5);
            let now = context.current();

            // Connect under the oldest suite. Both others are preferred over it.
            assert_eq!(
                record.reserve(&mut context, interval, 0, 1),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(), ConnectResult::Session);
            assert_eq!(record.admitted(now), [3, 2]);

            // A reserved replacement takes the only free slot.
            assert_eq!(
                record.reserve(&mut context, interval, 1, 2),
                ReserveResult::Reserved
            );
            assert!(record.admitted(now).is_empty());

            // Once it is released, only the suite preferred over it is admitted until the
            // cooldown ends.
            assert!(!record.release(1));
            assert_eq!(record.admitted(now), [3]);
            assert_eq!(record.admitted(now + interval), [3, 2]);

            // Once the suite of the last reservation is evicted, every suite is preferred over
            // it. The connection still admits only the suite preferred over its own.
            record.unregister(1);
            assert_eq!(record.admitted(now), [3]);
        });
    }

    #[test]
    fn test_reserve_with_unbounded_cooldown_does_not_panic() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<PublicKey, ()>::unknown();
            record.increment_primary();

            // The reservation cooldown saturates, so the jittered dial deadline must as well.
            assert_eq!(
                record.reserve(&mut context, Duration::MAX, 0, ()),
                ReserveResult::Reserved
            );
            record.release(0);
            assert_eq!(
                record.reserve(&mut context, Duration::MAX, 0, ()),
                ReserveResult::RateLimited
            );
        });
    }
}
