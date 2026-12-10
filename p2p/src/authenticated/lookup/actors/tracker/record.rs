use crate::{
    authenticated::dialing::{ConnectResult, DialStatus, ReserveResult, Sessions, Status},
    types::{self, Ingress},
};
use commonware_runtime::Clock;
use commonware_utils::SystemTimeExt;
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

    /// The connection with the peer.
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

impl<S: Clone + PartialEq> Record<S> {
    /// Create a new record with a known address.
    pub const fn known(addr: types::Address) -> Self {
        Self {
            address: Address::Known(addr),
            suites: Vec::new(),
            sessions: Sessions::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: false,
            next_reservable_at: SystemTime::UNIX_EPOCH,
            next_dial_at: SystemTime::UNIX_EPOCH,
        }
    }

    /// Create a new record with the local node's information.
    pub const fn myself() -> Self {
        Self {
            address: Address::Myself,
            suites: Vec::new(),
            sessions: Sessions::new(),
            primary_sets: 0,
            secondary_sets: 0,
            persistent: true,
            next_reservable_at: SystemTime::UNIX_EPOCH,
            next_dial_at: SystemTime::UNIX_EPOCH,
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
                self.sessions.invalidate(|_| false);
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
    /// A reserved or active connection becomes stale if no remaining peer set registers its
    /// suite.
    pub fn unregister(&mut self, index: u64) {
        self.suites.retain(|(registered, _)| *registered != index);
        let accepted = self.suites();
        self.sessions.invalidate(|suite| accepted.contains(suite));
    }

    /// Return the suite to dial the peer under: the one its latest peer set registers.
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
        self.sessions.status()
    }

    /// Returns `true` if a reservation under `suite` must wait at `now` for the cooldown of the
    /// peer's last reservation. A suite preferred over the suite of that reservation does not
    /// wait, as [Sessions::preferred] describes.
    pub fn cooling(&self, now: SystemTime, suite: &S) -> bool {
        now < self.next_reservable_at && !self.sessions.preferred(&self.suites()).contains(suite)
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

    /// Attempt to reserve the peer for connection.
    ///
    /// Checks that the peer is not ourselves, is currently inert, and that
    /// `suite` need not wait for the cooldown ([Self::cooling]). On success, computes a jittered
    /// `next_dial_at` and sets `next_reservable_at` to `now + interval`.
    pub fn reserve(
        &mut self,
        context: &mut (impl Rng + Clock),
        interval: Duration,
        suite: S,
    ) -> ReserveResult {
        if matches!(self.address, Address::Myself) || !matches!(self.status(), Status::Inert) {
            return ReserveResult::Unavailable;
        }
        let now = context.current();
        if self.cooling(now, &suite) {
            return ReserveResult::RateLimited;
        }
        self.sessions.reserve(suite);
        self.next_reservable_at = now.saturating_add_ext(interval);
        self.next_dial_at = self.next_reservable_at.add_jittered(context, interval / 2);
        ReserveResult::Reserved
    }

    /// Marks the reserved connection as connected.
    ///
    /// The peer must have the status [Status::Reserved].
    ///
    /// Returns [ConnectResult::Rejected] if the reservation was invalidated.
    pub fn connect(&mut self) -> ConnectResult {
        self.sessions.connect()
    }

    /// Releases any reservation on the peer.
    pub fn release(&mut self) {
        self.sessions.release();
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

    /// Returns `true` when reserved or active connection state should be torn down.
    pub fn needs_teardown(&self) -> bool {
        self.sessions.teardown(self.eligible())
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
        if self.status() != Status::Inert || !self.is_outbound_target() {
            return DialStatus::Unavailable;
        }
        let ingress = match &self.address {
            Address::Known(addr) => addr.ingress(),
            Address::Myself => return DialStatus::Unavailable,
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
    /// - The source IP matches the expected egress IP for this peer (if not bypass_ip_check)
    /// - We are not already connected or reserved
    pub fn acceptable(&self, source_ip: IpAddr, bypass_ip_check: bool) -> bool {
        if !self.eligible() || self.status() != Status::Inert {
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

            assert_eq!(record.status(), Status::Inert);
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, ()),
                ReserveResult::Reserved
            );
            assert_eq!(record.status(), Status::Reserved);

            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, ()),
                ReserveResult::Unavailable,
                "Cannot re-reserve when Reserved"
            );
            assert_eq!(record.status(), Status::Reserved);

            record.connect();
            assert_eq!(record.status(), Status::Active);

            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, ()),
                ReserveResult::Unavailable,
                "Cannot reserve when Active"
            );
            assert_eq!(record.status(), Status::Active);

            record.release();
            assert_eq!(record.status(), Status::Inert);

            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, ()),
                ReserveResult::Reserved
            );
            assert_eq!(record.status(), Status::Reserved);
            record.release();
            assert_eq!(record.status(), Status::Inert);
        });
    }

    #[test]
    fn test_needs_teardown_after_losing_eligibility() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<()>::known(test_address());
            record.increment_primary();

            assert!(!record.needs_teardown());
            assert!(!record.is_reserved_or_connected());
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, ()),
                ReserveResult::Reserved
            );
            assert!(!record.needs_teardown());
            assert!(record.is_reserved_or_connected());

            record.decrement_primary();
            assert!(record.needs_teardown());
            assert!(record.is_reserved_or_connected());

            record.connect();
            assert!(record.needs_teardown());
            assert!(record.is_reserved_or_connected());

            record.release();
            assert!(!record.needs_teardown());
            assert!(!record.is_reserved_or_connected());
        });
    }

    #[test]
    fn test_reserved_connect_rejected_after_address_change() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<()>::known(test_address());
            record.increment_primary();
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, ()),
                ReserveResult::Reserved
            );

            assert!(record.update(types::Address::Symmetric(SocketAddr::from((
                [54, 12, 1, 10],
                8081,
            ))),));
            assert!(record.needs_teardown());
            assert_eq!(record.connect(), ConnectResult::Rejected);
            assert_eq!(record.status(), Status::Reserved);

            record.release();
            assert!(!record.needs_teardown());
        });
    }

    #[test]
    #[should_panic]
    fn test_connect_when_not_reserved_panics_from_inert() {
        let mut record = Record::<()>::known(test_address());
        record.connect();
    }

    #[test]
    #[should_panic]
    fn test_connect_when_active_panics() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<()>::known(test_address());
            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, ()),
                ReserveResult::Reserved
            );
            record.connect();
            record.connect();
        });
    }

    #[test]
    #[should_panic]
    fn test_release_when_inert_panics() {
        let mut record = Record::<()>::known(test_address());
        record.release();
    }

    #[test]
    fn test_deletable_logic_detailed() {
        deterministic::Runner::default().start(|mut context| async move {
            assert!(!Record::<()>::myself().deletable());

            let mut record = Record::<()>::known(test_address());
            assert_eq!(record.primary_sets, 0);
            assert_eq!(record.status(), Status::Inert);
            assert!(record.deletable());

            record.increment_primary();
            assert!(!record.deletable());

            assert_eq!(
                record.reserve(&mut context, Duration::ZERO, ()),
                ReserveResult::Reserved
            );
            assert!(!record.deletable());

            record.connect();
            assert!(!record.deletable());

            record.release();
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

    #[test]
    fn test_acceptable_checks_eligibility_status_and_ip() {
        deterministic::Runner::default().start(|mut context| async move {
            use std::net::IpAddr;

            let egress_ip: IpAddr = [8, 8, 8, 8].into();
            let wrong_ip: IpAddr = [1, 2, 3, 4].into();
            let public_socket = SocketAddr::from(([8, 8, 8, 8], 8080));

            let mut record = Record::<()>::known(types::Address::Symmetric(public_socket));
            record.increment_primary();
            assert!(record.acceptable(egress_ip, false));
            assert!(!record.acceptable(wrong_ip, false));

            let record_not_eligible = Record::<()>::known(types::Address::Symmetric(public_socket));
            assert!(!record_not_eligible.acceptable(egress_ip, false));

            let mut record_reserved = Record::<()>::known(types::Address::Symmetric(public_socket));
            record_reserved.increment_primary();
            record_reserved.reserve(&mut context, Duration::ZERO, ());
            assert!(!record_reserved.acceptable(egress_ip, false));

            let mut record_connected =
                Record::<()>::known(types::Address::Symmetric(public_socket));
            record_connected.increment_primary();
            record_connected.reserve(&mut context, Duration::ZERO, ());
            record_connected.connect();
            assert!(!record_connected.acceptable(egress_ip, false));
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
            record.increment_primary();
            assert!(record.acceptable(wrong_ip, true));

            let record_not_eligible = Record::<()>::known(types::Address::Symmetric(public_socket));
            assert!(!record_not_eligible.acceptable(egress_ip, true));

            let mut record_reserved = Record::<()>::known(types::Address::Symmetric(public_socket));
            record_reserved.increment_primary();
            record_reserved.reserve(&mut context, Duration::ZERO, ());
            assert!(!record_reserved.acceptable(egress_ip, true));

            let mut record_connected =
                Record::<()>::known(types::Address::Symmetric(public_socket));
            record_connected.increment_primary();
            record_connected.reserve(&mut context, Duration::ZERO, ());
            record_connected.connect();
            assert!(!record_connected.acceptable(egress_ip, true));

            assert!(!Record::<()>::myself().acceptable(egress_ip, true));
        });
    }

    #[test]
    fn test_reserve_sets_next_dial() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<()>::known(test_address());
            record.increment_primary();
            let now = context.current();
            assert_eq!(record.dialable(now, true, true), DialStatus::Now);

            let interval = Duration::from_secs(1);
            assert_eq!(
                record.reserve(&mut context, interval, ()),
                ReserveResult::Reserved
            );
            record.release();

            // Immediately after release, dialable returns After with jittered time.
            let status = record.dialable(now, true, true);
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
            let interval = Duration::from_secs(5);

            assert_eq!(
                record.reserve(&mut context, interval, ()),
                ReserveResult::Reserved
            );
            record.release();

            // Immediate re-reserve is rate-limited.
            assert_eq!(
                record.reserve(&mut context, interval, ()),
                ReserveResult::RateLimited
            );

            // After interval elapses, reserve succeeds again.
            context.sleep(interval).await;
            assert_eq!(
                record.reserve(&mut context, interval, ()),
                ReserveResult::Reserved
            );
        });
    }

    /// Checks the rule of [Record::cooling]. After a reservation, a preferred suite reserves at
    /// once and the peer is dialable under it. The reserved suite, every suite below it, and a
    /// suite the peer is not accepted under wait. A suite the peer is no longer accepted under
    /// holds no accepted suite back.
    #[test]
    fn test_preferred_suite_skips_the_cooldown() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<u8>::known(test_address());
            record.increment_primary();
            for (index, suite) in [(0, 1), (1, 2), (2, 3)] {
                record.register(index, suite);
            }
            let interval = Duration::from_secs(5);
            let now = context.current();

            // A reservation under the middle suite holds back itself and the older suite.
            assert_eq!(
                record.reserve(&mut context, interval, 2),
                ReserveResult::Reserved
            );
            record.release();
            assert!(record.cooling(now, &1));
            assert!(record.cooling(now, &2));
            assert!(!record.cooling(now, &3));
            assert!(record.cooling(now, &4));
            for suite in [1, 2] {
                assert_eq!(
                    record.reserve(&mut context, interval, suite),
                    ReserveResult::RateLimited
                );
            }
            assert_eq!(record.dialable(now, true, true), DialStatus::Now);

            // The latest suite reserves at once. Every suite then waits.
            assert_eq!(
                record.reserve(&mut context, interval, 3),
                ReserveResult::Reserved
            );
            record.release();
            for suite in [1, 2, 3] {
                assert_eq!(
                    record.reserve(&mut context, interval, suite),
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
                record.reserve(&mut context, interval, 2),
                ReserveResult::Reserved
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
        assert_eq!(record_public.dialable(now, false, true), DialStatus::Now);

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
        assert_eq!(
            record_private_ingress.dialable(now, false, true),
            DialStatus::Unavailable
        );
        assert_eq!(
            record_private_ingress.dialable(now, true, true),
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
        assert_eq!(
            record_private_egress.dialable(now, false, true),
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
        assert_eq!(record_dns.dialable(now, false, true), DialStatus::Now);
        assert_eq!(
            record_dns.dialable(now, false, false),
            DialStatus::Unavailable
        );
    }

    #[test]
    fn test_reserve_with_unbounded_cooldown_does_not_panic() {
        deterministic::Runner::default().start(|mut context| async move {
            let mut record = Record::<()>::known(test_address());

            // An effectively unbounded cooldown must saturate the dial deadline too.
            assert_eq!(
                record.reserve(&mut context, Duration::MAX, ()),
                ReserveResult::Reserved
            );
            record.release();
            assert_eq!(
                record.reserve(&mut context, Duration::MAX, ()),
                ReserveResult::RateLimited
            );
        });
    }
}
