use commonware_utils::Array;
use std::time::SystemTime;

/// Merges `b` into `a`, keeping the earliest time.
pub(crate) fn earliest(a: Option<SystemTime>, b: SystemTime) -> Option<SystemTime> {
    Some(a.map_or(b, |a| a.min(b)))
}

/// Result of checking whether a peer is dialable.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DialStatus {
    /// Peer can be dialed immediately.
    Now,
    /// Peer will become dialable at the given time.
    After(SystemTime),
    /// Peer is not dialable.
    Unavailable,
}

/// Result of attempting to reserve a peer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ReserveResult {
    /// Reservation succeeded.
    Reserved,
    /// Reservation denied because not enough time has elapsed since the last reservation.
    RateLimited,
    /// Reservation denied for any other reason (already reserved, is self, etc.).
    Unavailable,
}

/// Connection status of a peer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Status {
    /// Initial state. The peer is not yet connected, and upgrades to [Status::Reserved] when
    /// reserved.
    Inert,

    /// The peer connection is reserved by an actor that is attempting to establish a connection.
    /// Will either be upgraded to [Status::Active] or downgraded to [Status::Inert].
    Reserved,

    /// The peer is connected. Returns to [Status::Inert] after the connection is closed.
    Active,
}

/// Result of connecting a reserved connection.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ConnectResult {
    /// The reservation is no longer valid and its connection must be closed.
    Rejected,
    /// The connection is the peer's session.
    Session,
}

/// A reserved or established connection with a peer.
#[derive(Clone, Debug)]
struct Session<S> {
    /// Suite the connection runs under.
    suite: S,

    /// If `true`, the tracker admitted the connection after its handshake.
    connected: bool,

    /// If `true`, the connection is no longer valid and must be closed.
    stale: bool,
}

/// The session of one peer: its reserved or active connection.
#[derive(Clone, Debug)]
pub struct Sessions<S> {
    /// The reserved or active connection.
    session: Option<Session<S>>,
}

impl<S: Clone + PartialEq> Sessions<S> {
    /// Creates the connections of a peer that has none.
    pub const fn new() -> Self {
        Self { session: None }
    }

    /// Returns the status of the session.
    pub const fn status(&self) -> Status {
        match &self.session {
            None => Status::Inert,
            Some(session) if session.connected => Status::Active,
            Some(_) => Status::Reserved,
        }
    }

    /// Reserves a connection under `suite` as the session of a peer that has none.
    ///
    /// # Panics
    ///
    /// Panics if the peer already has a session.
    pub fn reserve(&mut self, suite: S) {
        assert!(self.session.is_none(), "peer must not hold a session");
        self.session = Some(Session {
            suite,
            connected: false,
            stale: false,
        });
    }

    /// Marks the reserved connection as connected if `suites` admit it.
    ///
    /// Returns [ConnectResult::Rejected] if the reserved connection is stale or its suite is not
    /// in `suites`.
    ///
    /// # Panics
    ///
    /// Panics if no connection is reserved.
    pub fn connect(&mut self, suites: &[S]) -> ConnectResult {
        let reserved = self
            .session
            .as_mut()
            .filter(|session| !session.connected)
            .expect("peer must have a reservation before connecting");
        if reserved.stale || !suites.contains(&reserved.suite) {
            return ConnectResult::Rejected;
        }
        reserved.connected = true;
        ConnectResult::Session
    }

    /// Releases the session.
    ///
    /// # Panics
    ///
    /// Panics if the peer has no session.
    pub fn release(&mut self) {
        self.session
            .take()
            .expect("peer must hold the reservation being released");
    }

    /// Marks stale every connected connection whose suite fails `valid`.
    ///
    /// A connection that has not connected yet is checked against the suites it connects under
    /// ([Self::connect]).
    pub fn invalidate(&mut self, valid: impl Fn(&S) -> bool) {
        for session in self.session.iter_mut() {
            if session.connected && !valid(&session.suite) {
                session.stale = true;
            }
        }
    }

    /// Marks stale every connection, connected or not.
    pub fn expire(&mut self) {
        for session in self.session.iter_mut() {
            session.stale = true;
        }
    }

    /// Returns `true` if the session must be closed: it exists and is stale, or it exists at all
    /// if the peer is not `eligible`.
    pub fn teardown(&self, eligible: bool) -> bool {
        self.session
            .as_ref()
            .is_some_and(|session| session.stale || !eligible)
    }
}

/// Dialable peers and the next time it is worth querying again.
#[derive(Clone, Debug)]
pub struct Dialable<N: Array> {
    /// Peers that can be dialed immediately.
    pub peers: Vec<N>,

    /// Earliest known time at which another peer may become dialable.
    pub next_query_at: Option<SystemTime>,
}

impl<N: Array> Default for Dialable<N> {
    fn default() -> Self {
        Self {
            peers: Vec::new(),
            next_query_at: None,
        }
    }
}
