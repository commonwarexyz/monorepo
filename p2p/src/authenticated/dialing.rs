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

/// The session of one peer, its reserved or active connection, and its last reserved suite.
///
/// Methods that take `suites` expect the suites the peer is accepted under, most preferred
/// first.
#[derive(Clone, Debug)]
pub struct Sessions<S> {
    /// The reserved or active connection.
    session: Option<Session<S>>,

    /// Suite of the last reservation, kept after the reservation is released.
    last: Option<S>,
}

impl<S: Clone + PartialEq> Sessions<S> {
    /// Creates the connections of a peer that has none.
    pub const fn new() -> Self {
        Self {
            session: None,
            last: None,
        }
    }

    /// Returns the status of the session.
    pub const fn status(&self) -> Status {
        match &self.session {
            None => Status::Inert,
            Some(session) if session.connected => Status::Active,
            Some(_) => Status::Reserved,
        }
    }

    /// Returns the suites preferred over the suite of the last reservation: those listed before
    /// it, or all of `suites` if it is not among them.
    ///
    /// A reservation under one of these suites does not wait for the cooldown that the last
    /// reservation started:
    ///
    /// ```text
    ///   suites, most preferred first: [B, A]
    ///
    ///   last reservation   next under A   next under B
    ///   A                  waits          proceeds
    ///   B                  waits          waits
    /// ```
    ///
    /// A peer with a session is not reserved under any suite, so this applies once the session
    /// is released. While `suites` stays the same, a peer accepted under `n` suites is reserved at
    /// most `n` times within one cooldown.
    pub fn preferred<'a>(&self, suites: &'a [S]) -> &'a [S] {
        let end = suites
            .iter()
            .position(|suite| Some(suite) == self.last.as_ref())
            .unwrap_or(suites.len());
        &suites[..end]
    }

    /// Reserves a connection under `suite` as the session of a peer that has none.
    ///
    /// # Panics
    ///
    /// Panics if the peer already has a session.
    pub fn reserve(&mut self, suite: S) {
        assert!(self.session.is_none(), "peer must not hold a session");
        self.last = Some(suite.clone());
        self.session = Some(Session {
            suite,
            connected: false,
            stale: false,
        });
    }

    /// Marks the reserved connection as connected.
    ///
    /// Returns [ConnectResult::Rejected] if the connection is stale.
    ///
    /// # Panics
    ///
    /// Panics if no connection is reserved.
    pub fn connect(&mut self) -> ConnectResult {
        let reserved = self
            .session
            .as_mut()
            .filter(|session| !session.connected)
            .expect("peer must have a reservation before connecting");
        if reserved.stale {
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

    /// Marks stale every connection whose suite fails `valid`.
    pub fn invalidate(&mut self, valid: impl Fn(&S) -> bool) {
        for session in self.session.iter_mut() {
            if !valid(&session.suite) {
                session.stale = true;
            }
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
pub struct Dialable<C: Array> {
    /// Peers that can be dialed immediately.
    pub peers: Vec<C>,

    /// Earliest known time at which another peer may become dialable.
    pub next_query_at: Option<SystemTime>,
}

impl<C: Array> Default for Dialable<C> {
    fn default() -> Self {
        Self {
            peers: Vec::new(),
            next_query_at: None,
        }
    }
}
