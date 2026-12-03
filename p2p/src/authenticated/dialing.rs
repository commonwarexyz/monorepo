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
    /// Initial state. The peer is not yet connected.
    /// Will be upgraded to [Status::Reserved] when a reservation is made.
    Inert,

    /// The peer connection is reserved by an actor that is attempting to establish a connection.
    /// Will either be upgraded to [Status::Active] or downgraded to [Status::Inert].
    Reserved,

    /// The peer is connected.
    /// Returns to [Status::Inert] after the connection is closed, unless a connection reserved
    /// to replace it takes its place.
    Active,
}

/// Result of connecting a reserved connection.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ConnectResult {
    /// The reservation is no longer valid and its connection must be closed.
    Rejected,
    /// The connection is the peer's session.
    Session,
    /// The connection replaces the peer's session once that session closes.
    Replacement,
}

/// A reserved or established connection with a peer.
#[derive(Clone, Debug)]
struct Session<S> {
    /// Identifies the reservation that holds the connection.
    id: u64,

    /// Suite the connection runs under.
    suite: S,

    /// If `true`, the handshake completed and the connection carries traffic.
    connected: bool,

    /// If `true`, the connection is no longer valid and must be closed.
    stale: bool,
}

/// The connections of one peer: its session and a connection reserved to replace it.
///
/// A peer holds one session. While the session runs under a suite other than the most preferred
/// one, a second connection may be reserved to replace it. The replacement takes over when the
/// session closes:
///
/// ```text
///   status     session   replacement
///   --------   -------   -------------
///   Inert      -         -
///   Reserved   A         -               handshake under A
///   Active     A         -               B becomes the most preferred suite
///   Active     A         B (reserved)    handshake under B, A carries traffic
///   Active     A         B (connected)   the listener of B closes A, the dialer of B waits
///   Active     B         -               A closed
/// ```
///
/// A replacement that fails before it connects leaves the session as it was. Only the listener
/// of a replacement closes the session, and only once the replacement connected on its side. A
/// dialer whose replacement the listener refuses after the handshake therefore keeps its session.
/// If the dialer drops a replacement after the listener connected it, both connections close and
/// the peers connect again as they do after any lost connection.
///
/// Methods that take `suites` expect the suites the peer is accepted under, most preferred
/// first.
#[derive(Clone, Debug)]
pub struct Sessions<S> {
    /// The reserved or active connection.
    session: Option<Session<S>>,

    /// A connection reserved to replace an active session.
    replacement: Option<Session<S>>,
}

impl<S: Clone + PartialEq> Sessions<S> {
    /// Creates the connections of a peer that has none.
    pub const fn new() -> Self {
        Self {
            session: None,
            replacement: None,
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

    /// Returns the suites preferred over `suite`: those listed before it in `suites`, or all of
    /// them if `suite` is not listed.
    fn preferred<'a>(suites: &'a [S], suite: &S) -> &'a [S] {
        let end = suites
            .iter()
            .position(|listed| listed == suite)
            .unwrap_or(suites.len());
        &suites[..end]
    }

    /// Returns `true` if the session should be replaced: it is active under a suite other than
    /// `latest`, the most preferred one, and no replacement is reserved.
    pub fn replaceable(&self, latest: Option<&S>) -> bool {
        self.replacement.is_none()
            && self
                .session
                .as_ref()
                .zip(latest)
                .is_some_and(|(session, latest)| session.connected && session.suite != *latest)
    }

    /// Returns `true` if a connection may be reserved: the peer has no session, or its session
    /// is replaceable.
    pub fn available(&self, latest: Option<&S>) -> bool {
        self.session.is_none() || self.replaceable(latest)
    }

    /// Returns the suites a new connection may run under, most preferred first.
    ///
    /// A peer without a session may use any of `suites`. A peer with a replaceable session may
    /// use those preferred over the suite of that session.
    pub fn open(&self, suites: Vec<S>) -> Vec<S> {
        match &self.session {
            None => suites,
            Some(session) if self.replaceable(suites.first()) => {
                Self::preferred(&suites, &session.suite).to_vec()
            }
            Some(_) => Vec::new(),
        }
    }

    /// Returns `true` if a connection under `suite` may be reserved.
    ///
    /// A peer without a session may reserve under any suite. A peer with a replaceable session
    /// may reserve under a suite preferred over the suite of that session.
    pub fn reservable(&self, suites: &[S], suite: &S) -> bool {
        self.session.as_ref().is_none_or(|session| {
            self.replaceable(suites.first())
                && Self::preferred(suites, &session.suite).contains(suite)
        })
    }

    /// Reserves a connection under `suite` for reservation `id`, as the session if the peer has
    /// none and as its replacement otherwise.
    ///
    /// The caller checks [Self::reservable] first.
    pub fn reserve(&mut self, id: u64, suite: S) {
        let reserved = Some(Session {
            id,
            suite,
            connected: false,
            stale: false,
        });
        if self.session.is_none() {
            self.session = reserved;
            return;
        }
        assert!(self.replacement.is_none(), "replacement already reserved");
        self.replacement = reserved;
    }

    /// Marks the reserved connection as connected.
    ///
    /// Returns [ConnectResult::Rejected] if the connection is stale.
    ///
    /// # Panics
    ///
    /// Panics if no connection is reserved.
    pub fn connect(&mut self) -> ConnectResult {
        let session = self.session.as_mut().expect("Cannot connect an Inert peer");
        let (reserved, result) = if session.connected {
            let replacement = self
                .replacement
                .as_mut()
                .filter(|replacement| !replacement.connected)
                .expect("Cannot connect an Active peer without a reserved replacement");
            (replacement, ConnectResult::Replacement)
        } else {
            (session, ConnectResult::Session)
        };
        if reserved.stale {
            return ConnectResult::Rejected;
        }
        reserved.connected = true;
        result
    }

    /// Releases reservation `id`.
    ///
    /// Releasing the session leaves its replacement, if any, as the session. Releasing a
    /// replacement leaves the session as it is.
    ///
    /// Returns `true` if the session was released.
    ///
    /// # Panics
    ///
    /// Panics if the peer does not hold reservation `id`.
    pub fn release(&mut self, id: u64) -> bool {
        if self
            .replacement
            .as_ref()
            .is_some_and(|replacement| replacement.id == id)
        {
            self.replacement = None;
            return false;
        }
        assert!(
            self.session
                .as_ref()
                .is_some_and(|session| session.id == id),
            "Cannot release a reservation the peer does not hold"
        );
        self.session = self.replacement.take();
        true
    }

    /// Marks stale every connection whose suite fails `valid`.
    pub fn invalidate(&mut self, valid: impl Fn(&S) -> bool) {
        for session in self.session.iter_mut().chain(&mut self.replacement) {
            if !valid(&session.suite) {
                session.stale = true;
            }
        }
    }

    /// Returns whether the session and the replacement must be closed: each one that exists and
    /// is stale, or that exists at all if the peer is not `eligible`.
    pub fn teardown(&self, eligible: bool) -> (bool, bool) {
        let doomed = |session: &Option<Session<S>>| {
            session
                .as_ref()
                .is_some_and(|session| session.stale || !eligible)
        };
        (doomed(&self.session), doomed(&self.replacement))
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

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// Returns the connections of a peer with an active session under suite 1 as reservation 0.
    fn active() -> Sessions<u8> {
        let mut sessions = Sessions::new();
        sessions.reserve(0, 1);
        assert_eq!(sessions.connect(), ConnectResult::Session);
        sessions
    }

    /// Checks that a session under the most preferred suite cannot be replaced, that a more
    /// preferred suite may replace it, and that the replacement takes over once the session is
    /// released.
    #[test]
    fn test_replacement_takes_over_when_session_is_released() {
        // Nothing may be reserved while the session runs under the most preferred suite.
        let mut sessions = active();
        assert!(!sessions.available(Some(&1)));
        assert!(sessions.open(vec![1]).is_empty());
        assert!(!sessions.reservable(&[1], &1));

        // A more preferred suite may replace the session. No other suite may.
        let suites = [2, 1];
        assert!(sessions.available(Some(&2)));
        assert_eq!(sessions.open(suites.to_vec()), [2]);
        assert!(!sessions.reservable(&suites, &1));
        assert!(sessions.reservable(&suites, &2));

        // One replacement is reserved at a time.
        sessions.reserve(1, 2);
        assert!(!sessions.available(Some(&2)));
        assert!(sessions.open(suites.to_vec()).is_empty());
        assert!(!sessions.reservable(&suites, &2));

        // The replacement connects next to the session and takes over when the session is
        // released.
        assert_eq!(sessions.connect(), ConnectResult::Replacement);
        assert!(sessions.release(0));
        assert_eq!(sessions.status(), Status::Active);
        assert!(!sessions.available(Some(&2)));
        assert!(sessions.release(1));
        assert_eq!(sessions.status(), Status::Inert);
    }

    /// Checks that releasing a replacement, reserved or connected, leaves the session active and
    /// replaceable again.
    #[rstest]
    #[case::reserved(false)]
    #[case::connected(true)]
    fn test_released_replacement_leaves_session(#[case] connected: bool) {
        let mut sessions = active();
        sessions.reserve(1, 2);
        if connected {
            assert_eq!(sessions.connect(), ConnectResult::Replacement);
        }
        assert!(!sessions.release(1));
        assert_eq!(sessions.status(), Status::Active);
        assert!(sessions.available(Some(&2)));
    }

    /// Checks that a replacement still reserved when the session is released becomes a reserved
    /// session and connects as one.
    #[test]
    fn test_reserved_replacement_becomes_reserved_session() {
        let mut sessions = active();
        sessions.reserve(1, 2);
        assert!(sessions.release(0));
        assert_eq!(sessions.status(), Status::Reserved);
        assert_eq!(sessions.connect(), ConnectResult::Session);
        assert_eq!(sessions.status(), Status::Active);
    }

    /// Checks that a reserved connection that went stale cannot connect, whether it is the
    /// session or a replacement, and that a replacement connects next to a stale session.
    #[rstest]
    #[case::session(false, true, false, ConnectResult::Rejected)]
    #[case::replacement(true, false, true, ConnectResult::Rejected)]
    #[case::replacement_of_stale_session(true, true, false, ConnectResult::Replacement)]
    fn test_stale_connection_cannot_connect(
        #[case] replacing: bool,
        #[case] session_stale: bool,
        #[case] replacement_stale: bool,
        #[case] expected: ConnectResult,
    ) {
        let mut sessions = Sessions::new();
        sessions.reserve(0, 1);
        if replacing {
            assert_eq!(sessions.connect(), ConnectResult::Session);
            sessions.reserve(1, 2);
        }
        sessions.invalidate(|suite| match suite {
            1 => !session_stale,
            _ => !replacement_stale,
        });
        assert_eq!(sessions.connect(), expected);
    }

    /// Checks that teardown names each connection that is stale, and every connection of a peer
    /// that is not eligible.
    #[test]
    fn test_teardown_names_each_invalid_connection() {
        assert_eq!(Sessions::<u8>::new().teardown(false), (false, false));
        let mut sessions = active();
        assert_eq!(sessions.teardown(true), (false, false));
        assert_eq!(sessions.teardown(false), (true, false));
        sessions.reserve(1, 2);
        assert_eq!(sessions.teardown(false), (true, true));
        sessions.invalidate(|suite| *suite != 2);
        assert_eq!(sessions.teardown(true), (false, true));
        sessions.invalidate(|_| false);
        assert_eq!(sessions.teardown(true), (true, true));
    }

    /// Checks that releasing a reservation the peer does not hold panics.
    #[test]
    #[should_panic(expected = "Cannot release a reservation the peer does not hold")]
    fn test_release_of_unknown_reservation_panics() {
        active().release(1);
    }
}
