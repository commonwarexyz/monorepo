use crate::{
    authenticated::dialing::{
        ConnectResult, Decision, DialStatus, Dialing, Local, Pair, ReserveResult, Slot, Status,
        Teardown,
    },
    types::{self, Ingress},
};
use commonware_runtime::Clock;
use rand_core::Rng;
use std::{
    net::IpAddr,
    time::{Duration, SystemTime},
};

/// Represents information known about a peer's address.
#[derive(Clone, Debug)]
pub enum Address {
    /// Peer is the local node.
    Myself,

    /// Address is provided when peer is tracked.
    Known(types::Address),
}

/// Represents a record of a peer's address and associated information.
#[derive(Clone, Debug)]
pub struct Record<S> {
    /// Address state of the peer.
    address: Address,

    /// Suite each tracked peer set registers for the peer, oldest set first.
    suites: Vec<(u64, S)>,

    /// The connections with the peer and the order it is dialed in.
    dialing: Dialing<S>,

    /// Number of primary peer sets this peer is part of.
    primary_sets: usize,

    /// Number of secondary peer sets this peer is part of.
    secondary_sets: usize,

    /// If `true`, the record should persist even if the peer is not part of any peer sets.
    persistent: bool,
}

impl<S: Clone + PartialEq> Record<S> {
    /// Create a new record with a known address.
    pub const fn known(addr: types::Address) -> Self {
        Self {
            address: Address::Known(addr),
            suites: Vec::new(),
            dialing: Dialing::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: false,
        }
    }

    /// Create a new record with the local node's information.
    pub const fn myself() -> Self {
        Self {
            address: Address::Myself,
            suites: Vec::new(),
            dialing: Dialing::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: true,
        }
    }

    /// Update the record with a new address.
    ///
    /// Returns `true` if the address was changed, `false` if unchanged or self.
    pub fn update(&mut self, addr: types::Address) -> bool {
        match &mut self.address {
            Address::Myself => false,
            Address::Known(existing) => {
                if *existing == addr {
                    return false;
                }
                *existing = addr;
                self.dialing.expire();
                true
            }
        }
    }

    /// Record the suite that peer set `index` registers for the peer.
    ///
    /// Peer sets must be registered in increasing order of `index`.
    pub fn register(&mut self, index: u64, suite: S) {
        self.suites.push((index, suite));
    }

    /// Forget the suite that peer set `index` registered for the peer.
    ///
    /// A connected connection becomes stale if no remaining peer set registers its peer suite. A
    /// reserved one is checked when it connects ([Self::connect]).
    pub fn unregister(&mut self, index: u64) {
        self.suites.retain(|(registered, _)| *registered != index);
        let accepted = self.suites();
        self.dialing.invalidate(|suite| accepted.contains(suite));
    }

    /// Returns the suite each tracked peer set registers for the peer, with the set's index,
    /// oldest set first.
    pub fn registered(&self) -> &[(u64, S)] {
        &self.suites
    }

    /// Return the suite to dial the peer under first: the one its latest peer set registers.
    pub fn suite(&self) -> Option<&S> {
        self.suites.last().map(|(_, suite)| suite)
    }

    /// Return the suites to accept the peer under: each one a tracked peer set registers, from
    /// the latest set to the oldest.
    pub fn suites(&self) -> Vec<S> {
        let mut suites = Vec::new();
        for (_, suite) in self.suites.iter().rev() {
            if !suites.contains(suite) {
                suites.push(suite.clone());
            }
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
    /// Returns [ConnectResult::Rejected] if the address changed since the reservation, or if no
    /// tracked peer set registers its peer suite now.
    pub fn connect(&mut self, own: S) -> ConnectResult {
        let accepted = self.suites();
        self.dialing.connect(&accepted, own)
    }

    /// Releases reservation `id` ([Dialing::release]).
    pub fn release(&mut self, id: u64) -> bool {
        self.dialing.release(id)
    }

    /// Records that the dial that holds reservation `id` ends at `now` ([Dialing::ended]).
    pub fn dial_ended(&mut self, id: u64, now: SystemTime) {
        self.dialing.ended(id, now);
    }

    /// Returns `true` if a dial of the peer waits at `now` because the peer may be dialed
    /// under several pairs ([Dialing::held]).
    pub fn held(&self, now: SystemTime, interval: Duration, local: &Local<'_, S>) -> bool {
        self.dialing
            .held(now, interval, &self.suites, self.suite(), local)
            .is_some()
    }

    /// Returns which connection reservation `id` holds ([Dialing::slot]).
    pub fn slot(&self, id: u64) -> Option<Slot> {
        self.dialing.slot(id)
    }

    /// Returns `true` if this peer can be blocked.
    ///
    /// Only `Myself` cannot be blocked. Actual blocked status is tracked
    /// by the Directory via PrioritySet.
    pub const fn is_blockable(&self) -> bool {
        !matches!(self.address, Address::Myself)
    }

    /// Returns `true` while a connection is reserved or active.
    pub const fn is_reserved_or_connected(&self) -> bool {
        !matches!(self.status(), Status::Inert)
    }

    /// Returns whether the peer's connection and its replacement should be torn down.
    pub fn teardown(&self) -> Teardown {
        self.dialing.teardown(self.eligible())
    }

    /// Returns `true` when a reserved or active connection should be torn down.
    pub fn needs_teardown(&self) -> bool {
        self.teardown().any()
    }

    /// Returns the number of primary peer sets this peer is part of.
    pub const fn primary_sets(&self) -> usize {
        self.primary_sets
    }

    /// Returns the number of secondary peer sets this peer is part of.
    pub const fn secondary_sets(&self) -> usize {
        self.secondary_sets
    }

    /// Whether this peer should be dialed outbound (primary or persistent peers).
    ///
    /// Secondary peers remain eligible for inbound connections, but we reserve
    /// outbound dialing for primary peers and for persistent records
    /// that must stay dialable without a primary count.
    pub const fn is_outbound_target(&self) -> bool {
        self.primary_sets > 0 || self.persistent
    }

    /// Return the pair to dial the peer under next ([Self::target]), or `None` if the peer is
    /// not dialed: it is the local node, it is not an outbound target, its address is not
    /// valid, or no candidate may be dialed.
    pub fn outbound(
        &self,
        allow_private_ips: bool,
        allow_dns: bool,
        local: &Local<'_, S>,
    ) -> Option<Pair<S>> {
        // Rule the peer out by its role and address before building its candidates.
        let Address::Known(addr) = &self.address else {
            return None;
        };
        if !self.is_outbound_target() || !addr.ingress().is_valid(allow_private_ips, allow_dns) {
            return None;
        }
        self.target(local)
    }

    /// Check whether this record is dialable at the given time.
    ///
    /// Returns [DialStatus::Now] if the peer can be dialed immediately,
    /// [DialStatus::After] if it will become dialable at a future time,
    /// or [DialStatus::Unavailable] if it is not dialable at all. A peer with several pairs to
    /// dial also waits `interval` from the end of its last failed dial ([Dialing::dialable]).
    pub fn dialable(
        &self,
        now: SystemTime,
        interval: Duration,
        allow_private_ips: bool,
        allow_dns: bool,
        local: &Local<'_, S>,
    ) -> DialStatus {
        if self.outbound(allow_private_ips, allow_dns, local).is_none() {
            return DialStatus::Unavailable;
        }
        self.dialing
            .dialable(now, interval, &self.suites, self.suite(), local)
    }

    /// Returns `true` if the peer is eligible and `source_ip` matches its egress IP (unless
    /// `bypass_ip_check`). The state of its connections is not looked at ([Self::decide]).
    pub fn reachable(&self, source_ip: IpAddr, bypass_ip_check: bool) -> bool {
        if !self.eligible() {
            return false;
        }
        if bypass_ip_check {
            return true;
        }
        match &self.address {
            Address::Known(addr) => addr.egress_ip() == source_ip,
            Address::Myself => false,
        }
    }

    /// Return the ingress address for dialing, if known.
    pub fn ingress(&self) -> Option<Ingress> {
        match &self.address {
            Address::Myself => None,
            Address::Known(addr) => Some(addr.ingress()),
        }
    }

    /// Return the egress IP for filtering, if known.
    pub const fn egress_ip(&self) -> Option<IpAddr> {
        match &self.address {
            Address::Myself => None,
            Address::Known(addr) => Some(addr.egress_ip()),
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
    /// - It is part of at least one primary peer set, at least one secondary peer set, or
    ///   persistent
    pub const fn eligible(&self) -> bool {
        match &self.address {
            Address::Myself => false,
            Address::Known(_) => {
                self.primary_sets > 0 || self.secondary_sets > 0 || self.persistent
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner, deterministic};
    use std::{net::SocketAddr, time::Duration};

    /// Returns the suites of a local node that no peer set names, under a handshake in which
    /// every two suites pair.
    fn local<S: Clone + PartialEq>() -> Local<'static, S> {
        Local::new(&[], &[], |_, _| true)
    }

    /// Returns the pair of a dial under `peer` that leaves the own suite to the handshake.
    fn pair<S>(peer: S) -> Pair<S> {
        Pair { own: None, peer }
    }

    fn test_socket() -> SocketAddr {
        SocketAddr::from(([54, 12, 1, 9], 8080))
    }

    fn test_address() -> types::Address {
        types::Address::Symmetric(test_socket())
    }

    #[test]
    fn test_myself_initial_state() {
        let record = Record::<()>::myself();
        assert!(matches!(record.address, Address::Myself));
        assert_eq!(record.status(), Status::Inert);
        assert_eq!(record.primary_sets, 0);
        assert!(record.persistent);
        assert!(record.ingress().is_none());
        assert!(!record.is_blockable());
        assert_eq!(record.status(), Status::Inert);
        assert!(!record.deletable());
        assert!(!record.eligible());
    }

    #[test]
    fn test_known_initial_state() {
        let record = Record::<()>::known(test_address());
        assert!(matches!(record.address, Address::Known(_)));
        assert_eq!(record.status(), Status::Inert);
        assert_eq!(record.primary_sets, 0);
        assert!(!record.persistent);
        assert!(record.ingress().is_some());
        assert!(record.is_blockable());
        assert!(record.deletable());
        assert!(!record.eligible());
    }

    #[test]
    fn test_is_blockable() {
        // Myself is not blockable
        let record_myself = Record::<()>::myself();
        assert!(!record_myself.is_blockable());

        // Known peers are blockable
        let record_known = Record::<()>::known(test_address());
        assert!(record_known.is_blockable());
    }

    #[test]
    fn test_increment_decrement_and_deletable() {
        let mut record_known = Record::<()>::known(test_address());
        assert!(record_known.deletable());
        record_known.increment_primary();
        assert!(!record_known.deletable());
        record_known.decrement_primary();
        assert!(record_known.deletable());

        let mut record_myself = Record::<()>::myself();
        assert!(!record_myself.deletable());
        record_myself.increment_primary();
        assert!(!record_myself.deletable());
        record_myself.decrement_primary();
        assert!(!record_myself.deletable());
    }

    #[test]
    #[should_panic]
    fn test_decrement_panics_at_zero() {
        let mut record = Record::<()>::known(test_address());
        assert_eq!(record.primary_sets, 0);
        record.decrement_primary();
    }

    #[test]
    fn test_status_transitions_reserve_connect_release() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<()>::known(test_address());
            record.register(0, ());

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
            let mut record = Record::<()>::known(test_address());
            record.register(0, ());
            record.increment_primary();

            assert!(!record.needs_teardown());
            assert!(!record.is_reserved_or_connected());
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, pair(()), None),
                ReserveResult::Reserved
            );
            assert!(!record.needs_teardown());
            assert!(record.is_reserved_or_connected());

            record.decrement_primary();
            assert!(record.needs_teardown());
            assert!(record.is_reserved_or_connected());

            record.connect(());
            assert!(record.needs_teardown());
            assert!(record.is_reserved_or_connected());

            record.release(0);
            assert!(!record.needs_teardown());
            assert!(!record.is_reserved_or_connected());
        });
    }

    #[test]
    fn test_reserved_connect_rejected_after_address_change() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<()>::known(test_address());
            record.register(0, ());
            record.increment_primary();
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, pair(()), None),
                ReserveResult::Reserved
            );

            assert!(record.update(types::Address::Symmetric(SocketAddr::from((
                [54, 12, 1, 10],
                8081,
            ))),));
            assert!(record.needs_teardown());
            assert_eq!(record.connect(()), ConnectResult::Rejected);
            assert_eq!(record.status(), Status::Reserved);

            record.release(0);
            assert!(!record.needs_teardown());
        });
    }

    #[test]
    #[should_panic]
    fn test_connect_when_not_reserved_panics_from_inert() {
        let mut record = Record::<()>::known(test_address());
        record.connect(());
    }

    #[test]
    #[should_panic]
    fn test_connect_when_active_panics() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<()>::known(test_address());
            record.register(0, ());
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, pair(()), None),
                ReserveResult::Reserved
            );
            record.connect(());
            record.connect(());
        });
    }

    #[test]
    #[should_panic]
    fn test_release_when_inert_panics() {
        let mut record = Record::<()>::known(test_address());
        record.release(0);
    }

    #[test]
    fn test_deletable_logic_detailed() {
        deterministic::Runner::default().start(|mut context| async move {
            assert!(!Record::<()>::myself().deletable());

            let mut record = Record::<()>::known(test_address());
            record.register(0, ());
            assert_eq!(record.primary_sets, 0);
            assert_eq!(record.status(), Status::Inert);
            assert!(record.deletable());

            record.increment_primary();
            assert!(!record.deletable());

            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, pair(()), None),
                ReserveResult::Reserved
            );
            assert!(!record.deletable());

            record.connect(());
            assert!(!record.deletable());

            record.release(0);
            assert!(!record.deletable());

            record.decrement_primary();
            assert!(record.deletable());
        });
    }

    #[test]
    fn test_eligible_logic() {
        // Myself is never eligible
        assert!(!Record::<()>::myself().eligible());

        // Known records are only eligible when in a peer set
        let mut record_known = Record::<()>::known(test_address());
        assert!(!record_known.eligible(), "Not eligible when sets=0");
        record_known.increment_primary();
        assert!(record_known.eligible(), "Eligible when sets>0");
        record_known.decrement_primary();
        assert!(!record_known.eligible(), "Not eligible when sets=0 again");
    }

    /// Returns `true` if a claim of the peer from `source_ip` is admitted under some pair, as
    /// the directory answers a listener: the peer is reachable and its decision admits a pair.
    fn acceptable(record: &Record<()>, source_ip: IpAddr, bypass_ip_check: bool) -> bool {
        record.reachable(source_ip, bypass_ip_check)
            && !record
                .decide(SystemTime::UNIX_EPOCH, &local())
                .pairs
                .is_empty()
    }

    #[test]
    fn test_acceptable_checks_eligibility_status_and_ip() {
        deterministic::Runner::default().start(|mut context| async move {
            use std::net::IpAddr;

            let egress_ip: IpAddr = [8, 8, 8, 8].into();
            let wrong_ip: IpAddr = [1, 2, 3, 4].into();
            let public_socket = SocketAddr::from(([8, 8, 8, 8], 8080));

            let mut record = Record::<()>::known(types::Address::Symmetric(public_socket));
            record.register(0, ());
            record.increment_primary();
            assert!(acceptable(&record, egress_ip, false));
            assert!(!acceptable(&record, wrong_ip, false));

            let record_not_eligible = Record::<()>::known(types::Address::Symmetric(public_socket));
            assert!(!acceptable(&record_not_eligible, egress_ip, false));

            let mut record_reserved = Record::<()>::known(types::Address::Symmetric(public_socket));
            record_reserved.register(0, ());
            record_reserved.increment_primary();
            record_reserved.reserve(&mut context, Duration::ZERO, 0, pair(()), None);
            assert!(!acceptable(&record_reserved, egress_ip, false));

            let mut record_connected =
                Record::<()>::known(types::Address::Symmetric(public_socket));
            record_connected.register(0, ());
            record_connected.increment_primary();
            record_connected.reserve(&mut context, Duration::ZERO, 0, pair(()), None);
            record_connected.connect(());
            assert!(!acceptable(&record_connected, egress_ip, false));
        });
    }

    #[test]
    fn test_acceptable_bypass_ip_check() {
        deterministic::Runner::default().start(|mut context| async move {
            use std::net::IpAddr;

            let egress_ip: IpAddr = [8, 8, 8, 8].into();
            let wrong_ip: IpAddr = [1, 2, 3, 4].into();
            let public_socket = SocketAddr::from(([8, 8, 8, 8], 8080));

            let mut record = Record::<()>::known(types::Address::Symmetric(public_socket));
            record.register(0, ());
            record.increment_primary();
            assert!(acceptable(&record, wrong_ip, true));

            let record_not_eligible = Record::<()>::known(types::Address::Symmetric(public_socket));
            assert!(!acceptable(&record_not_eligible, egress_ip, true));

            let mut record_reserved = Record::<()>::known(types::Address::Symmetric(public_socket));
            record_reserved.register(0, ());
            record_reserved.increment_primary();
            record_reserved.reserve(&mut context, Duration::ZERO, 0, pair(()), None);
            assert!(!acceptable(&record_reserved, egress_ip, true));

            let mut record_connected =
                Record::<()>::known(types::Address::Symmetric(public_socket));
            record_connected.register(0, ());
            record_connected.increment_primary();
            record_connected.reserve(&mut context, Duration::ZERO, 0, pair(()), None);
            record_connected.connect(());
            assert!(!acceptable(&record_connected, egress_ip, true));

            assert!(!acceptable(&Record::<()>::myself(), egress_ip, true));
        });
    }

    #[test]
    fn test_reserve_sets_next_dial() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<()>::known(test_address());
            record.register(0, ());
            record.increment_primary();
            let now = context.current();
            assert_eq!(
                record.dialable(now, Duration::ZERO, true, true, &local()),
                DialStatus::Now
            );

            let interval = Duration::from_secs(1);
            assert_eq!(
                record.reserve(&mut context, interval, 0, pair(()), None),
                ReserveResult::Reserved
            );
            record.release(0);

            // Immediately after release, dialable returns After with jittered time.
            let status = record.dialable(now, Duration::ZERO, true, true, &local());
            match status {
                DialStatus::After(t) => {
                    assert!(t >= now + interval);
                    assert!(t <= now + interval * 2);
                }
                other => panic!("expected After, got {:?}", other),
            }
        });
    }

    #[test]
    fn test_reserve_rate_limited() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<()>::known(test_address());
            record.register(0, ());
            let interval = Duration::from_secs(5);

            assert_eq!(
                record.reserve(&mut context, interval, 0, pair(()), None),
                ReserveResult::Reserved
            );
            record.release(0);

            // Immediate re-reserve is rate-limited.
            assert_eq!(
                record.reserve(&mut context, interval, 0, pair(()), None),
                ReserveResult::RateLimited
            );

            // After interval elapses, reserve succeeds again.
            context.sleep(interval).await;
            assert_eq!(
                record.reserve(&mut context, interval, 0, pair(()), None),
                ReserveResult::Reserved
            );
        });
    }

    /// Checks that every reservation obeys [Record::cooling], including a preferred suite.
    #[test]
    fn test_replacement_waits_for_cooldown() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<u8>::known(test_address());
            record.increment_primary();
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
                record.dialable(now, Duration::ZERO, true, true, &local()),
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
            let mut record = Record::<u8>::known(test_address());
            record.increment_primary();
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

    #[test]
    fn test_dialable_checks_ingress_ip() {
        use Ingress;
        use std::net::IpAddr;

        let now = SystemTime::UNIX_EPOCH;

        // Public ingress, public egress - dialable
        let public_socket = SocketAddr::from(([8, 8, 8, 8], 8080));
        let mut record_public = Record::<()>::known(types::Address::Symmetric(public_socket));
        record_public.increment_primary();
        record_public.register(0, ());
        assert_eq!(
            record_public.dialable(now, Duration::ZERO, false, true, &local()),
            DialStatus::Now
        );

        // Private ingress (Socket), public egress - NOT dialable when allow_private_ips=false
        let private_ingress =
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)), 8080);
        let public_egress = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 9090);
        let asymmetric_private_ingress = types::Address::Asymmetric {
            ingress: Ingress::Socket(private_ingress),
            egress: public_egress,
        };
        let mut record_private_ingress = Record::<()>::known(asymmetric_private_ingress);
        record_private_ingress.increment_primary();
        record_private_ingress.register(0, ());
        assert_eq!(
            record_private_ingress.dialable(now, Duration::ZERO, false, true, &local()),
            DialStatus::Unavailable
        );
        assert_eq!(
            record_private_ingress.dialable(now, Duration::ZERO, true, true, &local()),
            DialStatus::Now
        );

        // Public ingress (Socket), private egress - dialable (egress not checked for dialing)
        let public_ingress = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 8080);
        let private_egress =
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)), 9090);
        let asymmetric_private_egress = types::Address::Asymmetric {
            ingress: Ingress::Socket(public_ingress),
            egress: private_egress,
        };
        let mut record_private_egress = Record::<()>::known(asymmetric_private_egress);
        record_private_egress.increment_primary();
        record_private_egress.register(0, ());
        assert_eq!(
            record_private_egress.dialable(now, Duration::ZERO, false, true, &local()),
            DialStatus::Now
        );

        // DNS ingress (no IP to check) - dialable (DNS private check happens at dial time)
        let dns_ingress = types::Address::Asymmetric {
            ingress: Ingress::Dns {
                host: commonware_utils::hostname!("example.com"),
                port: 8080,
            },
            egress: public_egress,
        };
        let mut record_dns = Record::<()>::known(dns_ingress);
        record_dns.increment_primary();
        record_dns.register(0, ());
        assert_eq!(
            record_dns.dialable(now, Duration::ZERO, false, true, &local()),
            DialStatus::Now
        );
        assert_eq!(
            record_dns.dialable(now, Duration::ZERO, false, false, &local()),
            DialStatus::Unavailable
        );
    }

    #[test]
    fn test_reserve_with_unbounded_cooldown_does_not_panic() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<()>::known(test_address());
            record.register(0, ());

            // An effectively unbounded cooldown must saturate the dial deadline too.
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

    /// Returns the pair of own suite `own` and peer suite `peer`.
    const fn both(own: u8, peer: u8) -> Pair<u8> {
        Pair {
            own: Some(own),
            peer,
        }
    }

    /// Returns a record of a primary peer that each of `suites` registers, with its set index.
    fn suited(suites: &[(u64, u8)]) -> Record<u8> {
        let mut record = Record::known(test_address());
        record.increment_primary();
        for (index, suite) in suites {
            record.register(*index, *suite);
        }
        record
    }

    /// Dials the peer under the pair [Record::target] gives as reservation `id` and returns the
    /// pair. The reservation takes no cooldown.
    fn dial(
        record: &mut Record<u8>,
        context: &mut deterministic::Context,
        id: u64,
        local: &Local<'_, u8>,
    ) -> Pair<u8> {
        let pair = record.target(local).expect("peer must have a pair to dial");
        assert_eq!(
            record.reserve(context, Duration::ZERO, id, pair.clone(), None),
            ReserveResult::Reserved
        );
        pair
    }

    /// Checks that a failed dial moves the next dial to the next candidate, that the candidates
    /// wrap around, and that a connection returns the next dial to the first.
    ///
    /// ```text
    ///   candidates   (2, 2) (1, 1)
    ///   dials        (2, 2) fails, (1, 1) fails, (2, 2) fails, (1, 1) connects
    ///   closed       the next dial is (2, 2) again
    /// ```
    #[test]
    fn test_position_advances_on_failed_dials_wraps_and_resets_on_connect() {
        deterministic::Runner::default().start(|mut context| async move {
            let own = [(0, 1), (1, 2)];
            let local = Local::new(&own, &[], |_, _| true);
            let mut record = suited(&[(0, 1), (1, 2)]);

            // Each failed dial moves to the next candidate and the order wraps.
            for (id, expected) in [both(2, 2), both(1, 1), both(2, 2)].into_iter().enumerate() {
                let id = id as u64;
                assert_eq!(dial(&mut record, &mut context, id, &local), expected);
                assert!(record.release(id));
            }

            // A connection returns the next dial to the first candidate.
            assert_eq!(dial(&mut record, &mut context, 3, &local), both(1, 1));
            assert_eq!(record.connect(1), ConnectResult::Session);
            assert!(record.release(3));
            assert_eq!(record.target(&local), Some(both(2, 2)));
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
            let mut record = suited(&own);
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, both(1, 1), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(1), ConnectResult::Session);

            // Three replacement dials fail, the last one under (3, 3).
            for (id, expected) in [(1, both(3, 3)), (2, both(2, 2)), (3, both(3, 3))] {
                assert_eq!(dial(&mut record, &mut context, id, &local), expected);
                assert!(!record.release(id));
            }

            // The connection closes, and the pair after (3, 3) is dialed.
            assert!(record.release(0));
            assert_eq!(record.target(&local), Some(both(2, 2)));
        });
    }

    /// Checks that a dial that fails while a claim of the peer arrives still moves the next dial:
    /// the decision for the claim changes nothing, and a reservation of the listener never moves
    /// the next dial.
    #[test]
    fn test_failed_dial_advances_although_the_peer_claimed_meanwhile() {
        deterministic::Runner::default().start(|mut context| async move {
            let own = [(0, 1), (1, 2)];
            let local = Local::new(&own, &[], |_, _| true);
            let mut record = suited(&[(0, 1), (1, 2)]);

            // A claim of the peer arrives while the dial is reserved. The decision admits
            // nothing, and the failed dial moves the next one to the older pair.
            assert_eq!(dial(&mut record, &mut context, 0, &local), both(2, 2));
            let decision = record.decide(context.current(), &local);
            assert!(decision.pairs.is_empty());
            assert!(record.release(0));
            assert_eq!(record.target(&local), Some(both(1, 1)));

            // A reservation of the listener that fails does not move the next dial.
            let decision = record.decide(context.current(), &local);
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 1, both(1, 1), Some(&decision)),
                ReserveResult::Reserved
            );
            assert!(record.release(1));
            assert_eq!(record.target(&local), Some(both(1, 1)));
        });
    }

    /// Checks that a peer with a connection is dialed only under the candidates ahead of the
    /// pair of the connection, cycling through them as replacement dials fail, and not at all once
    /// it connects under the first candidate.
    #[test]
    fn test_replacement_dials_use_only_the_candidates_ahead() {
        deterministic::Runner::default().start(|mut context| async move {
            let own = [(0, 1), (1, 2), (2, 3)];
            let local = Local::new(&own, &[], |_, _| true);
            let mut record = suited(&[(0, 1), (1, 2), (2, 3)]);

            // Connect under the last candidate.
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, both(1, 1), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(1), ConnectResult::Session);

            // Failed replacement dials cycle through the two candidates ahead.
            for (id, expected) in [both(3, 3), both(2, 2), both(3, 3)].into_iter().enumerate() {
                let id = id as u64 + 1;
                assert_eq!(dial(&mut record, &mut context, id, &local), expected);
                assert!(!record.release(id));
            }

            // A replacement under the middle candidate leaves only the first ahead.
            assert_eq!(dial(&mut record, &mut context, 4, &local), both(2, 2));
            assert_eq!(record.connect(2), ConnectResult::Replacement);
            assert!(record.release(0));
            assert_eq!(record.target(&local), Some(both(3, 3)));

            // With one candidate ahead, every failed dial tries it again and never the pair of
            // the connection or the one behind it.
            for id in 5..9 {
                assert_eq!(dial(&mut record, &mut context, id, &local), both(3, 3));
                assert!(!record.release(id));
            }

            // A replacement under the first candidate leaves nothing to dial.
            assert_eq!(dial(&mut record, &mut context, 9, &local), both(3, 3));
            assert_eq!(record.connect(3), ConnectResult::Replacement);
            assert!(record.release(4));
            assert_eq!(record.target(&local), None);
            assert_eq!(
                record.dialable(context.current(), Duration::ZERO, true, true, &local),
                DialStatus::Unavailable
            );
        });
    }

    /// Checks the bouncer answer: every accepted suite with any own key while the peer has no
    /// connection, exactly the candidates ahead of the connection with their own suites while it
    /// has one, and nothing during the cooldown or while a replacement is reserved.
    #[test]
    fn test_admitted_is_exactly_the_candidates_ahead() {
        deterministic::Runner::default().start(|mut context| async move {
            // Sets 0 to 2 give the local node and the peer a new suite each.
            let own = [(0, 10), (1, 11), (2, 12)];
            let local = Local::new(&own, &[], |_, _| true);
            let mut record = suited(&[(0, 20), (1, 21), (2, 22)]);
            let interval = Duration::from_secs(1);
            let now = context.current();
            assert_eq!(
                record.admitted(now, &local),
                [(22, None), (21, None), (20, None)]
            );

            // Connected under the pair of set 0, the pairs of sets 2 and 1 are admitted once the
            // cooldown ends.
            assert_eq!(
                record.reserve(&mut context, interval, 0, both(10, 20), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(10), ConnectResult::Session);
            assert!(record.admitted(now, &local).is_empty());
            let later = now + interval;
            assert_eq!(
                record.admitted(later, &local),
                [(22, Some(12)), (21, Some(11))]
            );

            // Nothing is admitted while a replacement is reserved. Once the replacement under
            // the pair of set 1 takes over, only the pair of set 2 is admitted.
            context.sleep(interval).await;
            assert_eq!(
                record.reserve(&mut context, interval, 1, both(11, 21), None),
                ReserveResult::Reserved
            );
            let latest = later + interval;
            assert!(record.admitted(latest, &local).is_empty());
            assert_eq!(record.connect(11), ConnectResult::Replacement);
            assert!(record.release(0));
            assert_eq!(record.admitted(latest, &local), [(22, Some(12))]);
        });
    }

    /// Checks a legacy V0 link once a newer set registers V1 for the same keys: V1 ranks ahead,
    /// so the bouncer admits the V1 pair alone. Suite 0 stands for V0 and suite 1 for V1, and
    /// only equal versions pair.
    #[test]
    fn test_legacy_link_admits_only_the_newer_version() {
        deterministic::Runner::default().start(|mut context| async move {
            let own = [(0, 0), (1, 1)];
            let local = Local::new(&own, &[], |own: &u8, peer: &u8| own == peer);
            let mut record = suited(&[(0, 0), (1, 1)]);
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, 0, both(0, 0), None),
                ReserveResult::Reserved
            );
            assert_eq!(record.connect(0), ConnectResult::Session);
            assert_eq!(record.admitted(context.current(), &local), [(1, Some(1))]);
        });
    }

    /// Checks a legacy suite without a connection: the bouncer admits the peer during
    /// the cooldown, and the reservation after the handshake refuses it for the cooldown.
    #[test]
    fn test_legacy_connect_without_a_link_is_refused_for_cooldown_after_the_handshake() {
        deterministic::Runner::default().start(|mut context| async move {
            let own = [(0, 1)];
            let local = Local::new(&own, &[], |_, _| true);
            let mut record = suited(&[(0, 1)]);
            let interval = Duration::from_secs(1);
            assert_eq!(
                record.reserve(&mut context, interval, 0, both(1, 1), None),
                ReserveResult::Reserved
            );
            assert!(record.release(0));
            let now = context.current();
            assert!(record.cooling(now));
            let decision = record.decide(now, &local);
            assert_eq!(decision.pairs, [(1, None)]);
            assert_eq!(
                record.reserve(&mut context, interval, 1, both(1, 1), Some(&decision),),
                ReserveResult::RateLimited
            );
        });
    }

    /// Checks that a pair several sets register is tried once, that a set that leaves the
    /// candidates unchanged keeps the position, and that a set that changes them returns the
    /// next dial to the preferred pair.
    #[test]
    fn test_dial_order_dedups_pairs_and_restarts_when_candidates_change() {
        deterministic::Runner::default().start(|mut context| async move {
            // Sets 0 and 1 register the pair (1, 1) and set 2 the preferred pair (1, 2). Five
            // failed dials cycle through the two pairs.
            let own = [(0, 1), (1, 1), (2, 1)];
            let local = Local::new(&own, &[], |_, _| true);
            let mut record = suited(&[(0, 1), (1, 1), (2, 2)]);
            record.reorder(&local);
            let cycle = [both(1, 2), both(1, 1), both(1, 2), both(1, 1), both(1, 2)];
            for (id, expected) in cycle.into_iter().enumerate() {
                let id = id as u64;
                assert_eq!(dial(&mut record, &mut context, id, &local), expected);
                assert!(record.release(id));
            }

            // Set 3 registers the pair of set 2 again. The candidates and the position stay.
            record.register(3, 2);
            let own = [(0, 1), (1, 1), (2, 1), (3, 1)];
            let local = Local::new(&own, &[], |_, _| true);
            record.reorder(&local);
            assert_eq!(record.target(&local), Some(both(1, 1)));

            // Set 4 gives the peer a new suite. The next dial returns to the preferred pair.
            record.register(4, 3);
            let own = [(0, 1), (1, 1), (2, 1), (3, 1), (4, 1)];
            let local = Local::new(&own, &[], |_, _| true);
            record.reorder(&local);
            assert_eq!(record.target(&local), Some(both(1, 3)));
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
            let mut record = suited(&own[..2]);
            record.reorder(&local);
            assert_eq!(dial(&mut record, &mut context, 0, &local), both(2, 2));
            assert!(record.release(0));
            assert_eq!(record.target(&local), Some(both(1, 1)));

            // Set 2 prefers the older pair and set 3 the newer one again.
            for (sets, expected) in [(3, both(1, 1)), (4, both(2, 2))] {
                let (index, suite) = own[sets - 1];
                record.register(index, suite);
                let local = Local::new(&own[..sets], &[], |_, _| true);
                record.reorder(&local);
                assert_eq!(record.target(&local), Some(expected));
            }
        });
    }
}
