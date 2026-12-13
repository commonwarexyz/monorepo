use crate::authenticated::Pairs;
use commonware_runtime::Clock;
use commonware_utils::{Array, SystemTimeExt};
use rand_core::Rng;
use std::{
    collections::HashMap,
    hash::Hash,
    time::{Duration, SystemTime},
};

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

    /// The peer is connected. Returns to [Status::Inert] after the connection is closed, unless a
    /// reserved replacement takes its place.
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

/// One of the two connections a peer may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// The peer's reserved or active connection.
    Session,
    /// The connection reserved to replace an active session.
    Replacement,
}

/// Which connections of a peer must be closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Teardown {
    /// If `true`, the session must be closed.
    pub session: bool,

    /// If `true`, the replacement must be closed.
    pub replacement: bool,
}

impl Teardown {
    /// Closes every connection of the peer.
    pub const ALL: Self = Self {
        session: true,
        replacement: true,
    };

    /// Returns `true` if any connection must be closed.
    pub const fn any(self) -> bool {
        self.session || self.replacement
    }
}

/// The two suites of one connection.
///
/// ```text
///   local node                                        peer
///   own suite (key a)  <------- connection ------->   peer suite (key b)
/// ```
///
/// Both ends sign the handshake, so a connection is identified by the pair and not by the peer
/// suite alone. Two pairs are equal when both suites are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair<S> {
    /// Suite the local node authenticates under. `None` leaves the choice to the handshake,
    /// until the connection tells the suite it used.
    pub own: Option<S>,

    /// Suite the peer is authenticated under.
    pub peer: S,
}

/// The suites of the local node, from which the pairs to reach a peer under are built.
#[derive(Clone, Copy)]
pub struct Local<'a, S> {
    /// Suite each tracked peer set registers for the local node, with the index of the set,
    /// oldest set first.
    pub own: &'a [(u64, S)],

    /// The latest suite of each protocol a peer set registered for the local node. An entry
    /// stays after its set is evicted.
    pub last: &'a [S],

    /// Tells which suites can be the two suites of one connection.
    pub pairs: Pairs<S>,
}

impl<'a, S: Clone + PartialEq> Local<'a, S> {
    /// Returns the suites of the local node: `own` registered by the tracked peer sets, oldest
    /// set first, and `last` registered per protocol by any peer set.
    pub const fn new(own: &'a [(u64, S)], last: &'a [S], pairs: Pairs<S>) -> Self {
        Self { own, last, pairs }
    }

    /// Returns the own suite both ends prefer for a connection under `peer`: the one the
    /// newest tracked set registers for the local node among those that pair with `peer`.
    ///
    /// The peer dials the local node under its newest suite, so both ends prefer one pair once
    /// they track the same sets.
    fn newest(&self, peer: &S) -> Option<&S> {
        self.own
            .iter()
            .rev()
            .map(|(_, own)| own)
            .find(|own| (self.pairs)(own, peer))
    }

    /// Returns the own suite to dial a peer under `peer` with while no tracked set registers
    /// one that pairs with it: the last such one any peer set registered, or `None` for the
    /// choice of the handshake.
    ///
    /// It only chooses a key for a dial. A connection is never replaced on account of it.
    pub fn retained(&self, peer: &S) -> Option<S> {
        self.last
            .iter()
            .find(|own| (self.pairs)(own, peer))
            .cloned()
    }

    /// Returns `pair` as it is dialed: a candidate without an own suite takes the one
    /// [Self::retained] gives, if any.
    fn dialed(&self, mut pair: Pair<S>) -> Pair<S> {
        if pair.own.is_none() {
            pair.own = self.retained(&pair.peer);
        }
        pair
    }

    /// Returns the suite tracked peer set `index` registers for the local node, if it names it.
    fn at(&self, index: u64) -> Option<&S> {
        self.own
            .iter()
            .find(|(registered, _)| *registered == index)
            .map(|(_, own)| own)
    }

    /// Returns the pairs to reach a peer under, most preferred first, without duplicates.
    ///
    /// `suites` is the suite each tracked peer set registers for the peer, with the index of
    /// the set, oldest set first. `latest` is the suite the peer is dialed under first: that of
    /// its newest set, or of a bootstrapper no tracked set names.
    ///
    /// ```text
    ///   tracked sets     set 10: local a0, peer b0     set 11: local a1     set 12: peer b2
    ///
    ///   candidates       (a1, b2)   preferred: peer's newest suite, newest own suite
    ///                    (a0, b0)   set 10 names both
    /// ```
    ///
    /// The preferred pair comes first. Then comes the pair of each tracked set that names both
    /// ends, newest set first. A node that is ahead of its peer reaches it under one of those:
    /// the peer accepts the pair of a set it tracks, and refuses keys of a set it has not
    /// learned. A peer that no tracked set names (`suites` is empty, a bootstrapper) is
    /// reached under `latest` with each own suite the tracked sets register that pairs with
    /// it, newest set first.
    ///
    /// The preferred pair has no own suite while no tracked set registers one that pairs with
    /// `latest`. It then stands for a connection under `latest` with any own key, so a node
    /// that no tracked set names never replaces a connection on account of its own key.
    pub fn candidates(&self, suites: &[(u64, S)], latest: Option<&S>) -> Vec<Pair<S>> {
        let Some(latest) = latest else {
            return Vec::new();
        };
        let preferred = Pair {
            own: self.newest(latest).cloned(),
            peer: latest.clone(),
        };
        let unnamed = self
            .own
            .iter()
            .rev()
            .filter(|(_, own)| suites.is_empty() && (self.pairs)(own, latest))
            .map(|(_, own)| Pair {
                own: Some(own.clone()),
                peer: latest.clone(),
            });
        let shared = suites.iter().rev().filter_map(|(index, peer)| {
            self.at(*index).map(|own| Pair {
                own: Some(own.clone()),
                peer: peer.clone(),
            })
        });
        let mut candidates = vec![preferred];
        for pair in unnamed.chain(shared) {
            if !candidates.contains(&pair) {
                candidates.push(pair);
            }
        }
        candidates
    }
}

/// Makes `suite` the latest suite of its protocol in `last`: it takes the place of the suite it
/// pairs with, if any.
pub(crate) fn remember<S: Clone>(pairs: Pairs<S>, last: &mut Vec<S>, suite: &S) {
    last.retain(|held| !pairs(held, suite));
    last.push(suite.clone());
}

/// Returns the position of `pair` in `candidates`, or their count if it is not one of them.
///
/// A candidate without an own suite stands for a connection under its peer suite, whatever own
/// suite the handshake chose.
fn rank<S: PartialEq>(candidates: &[Pair<S>], pair: &Pair<S>) -> usize {
    candidates
        .iter()
        .position(|candidate| {
            candidate.peer == pair.peer && (candidate.own.is_none() || candidate.own == pair.own)
        })
        .unwrap_or(candidates.len())
}

/// What a listener is told for the peer that claims to dial, before it answers the handshake.
///
/// The decision travels with its handshake. The listener hands it back when it asks to reserve
/// the connection, and the tracker keeps nothing for a claim:
///
/// ```text
///   listener task                       tracker
///     claim: name  ---- acceptable ---->  ranks the pairs once, changes nothing
///                  <--- Decision -------
///     handshake under an admitted pair
///     reserve      ---- listen(pair, Decision) ---->  admits under the decision
/// ```
///
/// A claim is not authenticated, so it writes no tracker state. A party that only sends the name
/// of a peer therefore cannot keep that peer from connecting, and a second claim with the same
/// name cannot undo the decision of a handshake that is running. Peer sets registered meanwhile
/// do not undo it either.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision<S> {
    /// Reservation of the connection the peer had then, if it had connected.
    pub live: Option<u64>,

    /// The pairs admitted: a suite of the peer with the own suite it must dial, or `None` for
    /// any key the local node holds.
    pub pairs: Vec<(S, Option<S>)>,
}

impl<S: PartialEq> Decision<S> {
    /// Returns `true` if the decision admitted a connection under `pair`.
    pub fn admits(&self, pair: &Pair<S>) -> bool {
        self.pairs
            .iter()
            .any(|(peer, own)| *peer == pair.peer && (own.is_none() || *own == pair.own))
    }

    /// Returns the suite of the peer of each admitted pair, in order.
    #[cfg(test)]
    pub fn peer(self) -> Vec<S> {
        self.pairs.into_iter().map(|(peer, _)| peer).collect()
    }
}

/// A reserved or established connection with a peer.
#[derive(Clone, Debug)]
struct Session<S> {
    /// Identifies the reservation that holds the connection.
    id: u64,

    /// Suites the connection runs under.
    pair: Pair<S>,

    /// If `true`, the tracker admitted the connection after its handshake.
    connected: bool,

    /// If `true`, the connection is no longer valid and must be closed.
    stale: bool,
}

/// The connections of one peer: its session and a connection reserved to replace it.
///
/// A peer holds one session. While a candidate [Pair] is preferred over the pair of the session
/// ([Local::candidates]), a second connection may be reserved to replace it. The replacement
/// takes over when the session closes:
///
/// ```text
///   status     session   replacement
///   --------   -------   -------------
///   Inert      -         -
///   Reserved   (a, b)    -                handshake under own suite a and peer suite b
///   Active     (a, b)    -                a set gives either end a new suite: (a', b) or (a, b')
///   Active     (a, b)    (a', b)          handshake under (a', b), (a, b) carries traffic
///   Active     (a, b)    (a', b) up       each end installs (a', b) in its router, then closes (a, b)
///   Active     (a', b)   -                (a, b) closed
/// ```
///
/// A connection is connected once the tracker admits it, before the router of its end installs
/// it. The tracker of each end asks the session to close once the router of that end has
/// installed the replacement, and only if the replacement is still pending then. A replacement
/// refused or withdrawn before then leaves the session as it was. A replacement that ends on its
/// own once installed, or a far end that closes the session first, can leave an end without a
/// connection until the peers connect again. [Self::teardown] closes connections at once, whatever
/// the state of a replacement.
///
/// A replacement is ranked against the session once, when it is chosen: by the dialer when it
/// reserves the dial, by the listener before it answers the handshake. Neither end ranks it again
/// when it connects, so both install it. If a tracked set registers the suites of the session
/// again while a replacement is in flight, a later replacement moves the connection back.
///
/// Only the peer suite of a connection makes it stale ([Self::invalidate]). The own suite never
/// does, whether or not a tracked set still registers it.
///
/// Methods that take `suites` expect the suites the peer is accepted under, most preferred
/// first. Methods that take `candidates` expect the pairs to reach the peer under, most
/// preferred first. A pair that is not a candidate ranks after all of them.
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

    /// Returns the pair of the session if a replacement may be reserved for it: the session is
    /// connected and the replacement slot is free.
    fn replaceable(&self) -> Option<&Pair<S>> {
        self.session
            .as_ref()
            .filter(|session| session.connected && self.replacement.is_none())
            .map(|session| &session.pair)
    }

    /// Returns the candidates a new connection may run under, most preferred first.
    ///
    /// A peer without a session may use any of `candidates`. A peer with a replaceable session
    /// may use only those preferred over the pair of that session, never that pair or one
    /// behind it:
    ///
    /// ```text
    ///   candidates        (a2, b2)   (a1, b1)   (a0, b0)
    ///   no session        (a2, b2)   (a1, b1)   (a0, b0)
    ///   session (a1, b1)  (a2, b2)
    ///   session (a2, b2)  none
    /// ```
    pub fn ahead<'a>(&self, candidates: &'a [Pair<S>]) -> &'a [Pair<S>] {
        if self.session.is_none() {
            return candidates;
        }
        self.replaceable()
            .map_or(&[], |session| &candidates[..rank(candidates, session)])
    }

    /// Returns the pairs the peer may complete a handshake under: a suite the peer
    /// authenticates under with the own suite it must dial, or `None` for any key the local
    /// node holds.
    ///
    /// A peer without a session may use any of `suites` with any own key. A peer with a
    /// replaceable session may use exactly the candidates preferred over the pair of that
    /// session. The listener refuses any other pair before it answers, so a dial
    /// that would not replace the session never completes: its dialer closes its end of the
    /// session as soon as its replacement is up.
    ///
    /// A local node that no tracked set registers an own suite for, among those that pair with
    /// a suite of the peer, prefers no own key for that suite. It admits each such suite that
    /// is ahead of the peer suite of the session, under any key it holds:
    ///
    /// ```text
    ///   suites of the peer   v2   v1   v0      newest first, the local node holds key b
    ///   session (b, v0)      admits v2 and v1 under any own key
    ///   session (b, v1)      admits v2
    ///   session (b, v2)      admits nothing
    /// ```
    ///
    /// A peer that has not learned the set that registers v2 yet moves its connection to v1
    /// this way. The candidates come first, most preferred first, then the suites admitted
    /// under any key.
    pub fn open(
        &self,
        suites: &[S],
        candidates: &[Pair<S>],
        local: &Local<'_, S>,
    ) -> Vec<(S, Option<S>)> {
        if self.session.is_none() {
            return suites.iter().map(|suite| (suite.clone(), None)).collect();
        }
        let Some(session) = self.replaceable() else {
            return Vec::new();
        };
        let mut pairs: Vec<_> = candidates[..rank(candidates, session)]
            .iter()
            .filter(|candidate| suites.contains(&candidate.peer))
            .map(|candidate| (candidate.peer.clone(), candidate.own.clone()))
            .collect();
        let live = suites
            .iter()
            .position(|suite| *suite == session.peer)
            .unwrap_or(suites.len());
        for suite in &suites[..live] {
            let any = (suite.clone(), None);
            if local.newest(suite).is_none() && !pairs.contains(&any) {
                pairs.push(any);
            }
        }
        pairs
    }

    /// Returns the reservation of the session if it has connected, as a listener notes it
    /// when it decides which pairs may replace the session.
    pub fn live(&self) -> Option<u64> {
        self.session
            .as_ref()
            .filter(|session| session.connected)
            .map(|session| session.id)
    }

    /// Returns `true` if a connection that a listener admitted while the session was `live`
    /// may still be reserved: the peer has no session, or it has that same session and no
    /// replacement reserved.
    ///
    /// The listener ranked the connection before it answered the handshake. Peer sets
    /// registered since do not undo that, so the pair is not ranked again.
    pub fn admitted(&self, live: Option<u64>) -> bool {
        if self.session.is_none() {
            return true;
        }
        self.replaceable().is_some() && self.live() == live
    }

    /// Returns `true` if a connection may be reserved: as the session of a peer that has none,
    /// or as the replacement of a connected session that has none reserved.
    pub fn free(&self) -> bool {
        self.session.is_none() || self.replaceable().is_some()
    }

    /// Reserves a connection under `pair` for reservation `id`, as the session if the peer has
    /// none and as its replacement otherwise.
    ///
    /// The caller reserves a dial under a pair [Self::ahead] lists, and checks [Self::admitted]
    /// for a handshake the listener answered first. That is the one time a connection is ranked against the
    /// session. Each end judges it once, so a set registered while the handshake runs cannot
    /// make one end install the replacement and the other refuse it.
    ///
    /// # Panics
    ///
    /// Panics if the session has not connected or a replacement is already reserved.
    pub fn reserve(&mut self, id: u64, pair: Pair<S>) {
        let reserved = Some(Session {
            id,
            pair,
            connected: false,
            stale: false,
        });
        if self.session.is_none() {
            self.session = reserved;
            return;
        }
        assert!(
            self.session
                .as_ref()
                .is_some_and(|session| session.connected),
            "session must be connected before its replacement is reserved"
        );
        assert!(
            self.replacement.is_none(),
            "replacement must not already be reserved"
        );
        self.replacement = reserved;
    }

    /// Marks the reserved connection as connected under the own suite `own` its handshake used,
    /// if `suites` admit it.
    ///
    /// Returns [ConnectResult::Rejected] if the reserved connection is stale or its peer suite
    /// is not in `suites`, and leaves every connection as it was.
    ///
    /// A replacement is not ranked against the session again. Each end ranked it once
    /// ([Self::reserve]), and the listener switches to it when the handshake completes, without
    /// hearing from the dialer again:
    ///
    /// ```text
    ///   dialer, session (a, b)                    listener, session (a, b)
    ///     reserves (a', b), ranked here
    ///     ----------- handshake (a', b) -------->   ranked before it answers
    ///                                               connects (a', b), closes (a, b)
    ///     connects (a', b), not ranked again
    /// ```
    ///
    /// A dialer that ranked the replacement again here, and refused it because a set registered
    /// meanwhile ranks it behind, would close it after the listener closed the session, and
    /// both ends would be without a connection. If peer sets registered since the reservation
    /// prefer another pair, the next dial replaces the connection again ([Self::ahead]).
    ///
    /// # Panics
    ///
    /// Panics if no connection is reserved.
    pub fn connect(&mut self, suites: &[S], own: S) -> ConnectResult {
        let session = self
            .session
            .as_mut()
            .expect("peer must have a reservation before connecting");
        let (reserved, result) = if session.connected {
            let replacement = self
                .replacement
                .as_mut()
                .filter(|replacement| !replacement.connected)
                .expect("active peer must have a reserved replacement before connecting");
            (replacement, ConnectResult::Replacement)
        } else {
            (session, ConnectResult::Session)
        };
        if reserved.stale || !suites.contains(&reserved.pair.peer) {
            return ConnectResult::Rejected;
        }
        reserved.pair.own = Some(own);
        reserved.connected = true;
        result
    }

    /// Returns `true` if the connection reservation `id` holds has connected.
    pub fn connected(&self, id: u64) -> bool {
        self.session
            .iter()
            .chain(&self.replacement)
            .any(|session| session.id == id && session.connected)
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
        let slot = self
            .slot(id)
            .expect("peer must hold the reservation being released");
        match slot {
            Slot::Session => {
                self.session = self.replacement.take();
                true
            }
            Slot::Replacement => {
                self.replacement = None;
                false
            }
        }
    }

    /// Returns which connection reservation `id` holds, or `None` if the peer does not hold it.
    pub fn slot(&self, id: u64) -> Option<Slot> {
        let holds =
            |session: &Option<Session<S>>| session.as_ref().is_some_and(|session| session.id == id);
        if holds(&self.session) {
            Some(Slot::Session)
        } else if holds(&self.replacement) {
            Some(Slot::Replacement)
        } else {
            None
        }
    }

    /// Marks stale every connected connection whose peer suite fails `valid`.
    ///
    /// A connection that has not connected yet is checked against the suites it connects under
    /// ([Self::connect]). The own suite of a connection is never checked.
    pub fn invalidate(&mut self, valid: impl Fn(&S) -> bool) {
        for session in self.session.iter_mut().chain(&mut self.replacement) {
            if session.connected && !valid(&session.pair.peer) {
                session.stale = true;
            }
        }
    }

    /// Marks stale every connection, connected or not.
    pub fn expire(&mut self) {
        for session in self.session.iter_mut().chain(&mut self.replacement) {
            session.stale = true;
        }
    }

    /// Returns which connections must be closed: each one that exists and is stale, or that
    /// exists at all if the peer is not `eligible`.
    pub fn teardown(&self, eligible: bool) -> Teardown {
        let doomed = |session: &Option<Session<S>>| {
            session
                .as_ref()
                .is_some_and(|session| session.stale || !eligible)
        };
        Teardown {
            session: doomed(&self.session),
            replacement: doomed(&self.replacement),
        }
    }
}

/// The connections of one peer, the order it is dialed in, and the deadlines of its next
/// reservation and dial.
///
/// The record of the peer tells which suites the peer is reached under. Methods that take
/// `accepted` expect the suites the peer is accepted under, most preferred first. Methods that
/// take `registered` and `latest` expect the suite each tracked peer set registers for the peer,
/// with the index of the set, oldest set first, and the suite the peer is dialed under first
/// ([Local::candidates]).
#[derive(Clone, Debug)]
pub struct Dialing<S> {
    /// The connection with the peer and the connection reserved to replace it.
    sessions: Sessions<S>,

    /// The pair of the last dial of the peer, as dialed, if one was reserved since the last
    /// connection and since the pairs the peer is dialed under last changed. The next dial runs
    /// under the pair after it ([Self::target]).
    ///
    /// ```text
    ///   a dial is reserved                             its pair
    ///   a registration changes the dialed pairs        none: the first pair is next
    ///   a registration leaves them unchanged           unchanged
    ///   a connection is admitted                       none
    ///   a dial fails                                   unchanged: the pair after it is next
    /// ```
    tried: Option<Pair<S>>,

    /// The pairs the peer is dialed under as of the last registered peer set. A registration
    /// that changes them returns the next dial to the first ([Self::reorder]).
    order: Vec<Pair<S>>,

    /// The earliest time we are willing to reserve this peer again.
    next_reservable_at: SystemTime,

    /// The earliest time we are willing to dial this peer.
    next_dial_at: SystemTime,

    /// When the last dial of the peer that never connected ended, if one did. The next dial of
    /// a peer with several pairs waits from then ([Self::held]).
    ///
    /// ```text
    ///   a dial is released before it connected       the time of the release
    ///   a dial connects, or its connection closes    unchanged
    ///   the listener reserves a connection           unchanged
    ///   a registration changes the dialed pairs      unchanged
    /// ```
    ///
    /// It is never cleared, as it only matters for one interval and its jitter. The time of
    /// the next dial cannot hold it: that one is set when a connection is reserved, for a
    /// handshake the listener answered too, and a peer with one pair is dialed by it alone.
    /// Whether the peer has several pairs is known only when the next dial is due.
    dial_ended_at: Option<SystemTime>,
}

impl<S: Clone + PartialEq> Dialing<S> {
    /// Creates the state of a peer that has no connection and was never reserved.
    pub const fn new() -> Self {
        Self {
            sessions: Sessions::new(),
            tried: None,
            order: Vec::new(),
            next_reservable_at: SystemTime::UNIX_EPOCH,
            next_dial_at: SystemTime::UNIX_EPOCH,
            dial_ended_at: None,
        }
    }

    /// Returns the connection status of the peer.
    pub const fn status(&self) -> Status {
        self.sessions.status()
    }

    /// Return the pair to dial the peer under next, or `None` if no candidate may be dialed.
    ///
    /// A peer without a connection is dialed under any candidate. A peer with a connection is
    /// dialed only under the candidates ranked ahead of the pair of that connection, to replace
    /// it, and never under that pair or one behind it. Each failed dial moves to the next pair
    /// that may be dialed, the last wraps around to the first, and a connection returns to the
    /// first ([Self::release], [Self::connect]):
    ///
    /// ```text
    ///   candidates            (a2, b2)   (a1, b1)   (a0, b0)
    ///
    ///   connection            dials, one step for each failed dial
    ///   none                  (a2, b2), (a1, b1), (a0, b0), (a2, b2), ...
    ///   under (a0, b0)        (a2, b2), (a1, b1), (a2, b2), ...
    ///   under (a1, b1)        (a2, b2), (a2, b2), ...
    ///   under (a2, b2)        nothing
    /// ```
    ///
    /// The next dial follows the pair tried last, not a count of failed dials: it runs under
    /// the first pair that may be dialed now and comes after the pair of the last dial. So the
    /// place holds when the connection closes and more pairs may be dialed:
    ///
    /// ```text
    ///   connection under (a0, b0)     the dial of (a2, b2) failed last
    ///   (a0, b0) still open           (a1, b1) is next
    ///   (a0, b0) closed               (a1, b1) is next
    ///
    ///   connection under (a1, b1)     the dial of (a2, b2) failed last
    ///   (a1, b1) still open           (a2, b2) is next, the only pair ahead
    ///   (a1, b1) closed               (a1, b1) is next
    /// ```
    ///
    /// The peer refuses the pair of a set it has not learned and accepts the pair of a set it
    /// tracks, so a node that is ahead of its peer reaches it under an older pair and replaces
    /// that connection once the peer has learned the newer set. The node would otherwise wait
    /// for the peer to dial it, and a peer that never dials the node would stay out of reach
    /// until it learned the newer set.
    ///
    /// A candidate without an own suite is dialed with the last own suite a peer set registered
    /// that pairs with it, or with the choice of the handshake.
    pub fn target(
        &self,
        registered: &[(u64, S)],
        latest: Option<&S>,
        local: &Local<'_, S>,
    ) -> Option<Pair<S>> {
        let candidates = local.candidates(registered, latest);
        let ahead = self.sessions.ahead(&candidates);

        // Find the place after the pair tried last, compared as dialed. A pair that is not a
        // candidate gives none, and the first pair is next.
        let next = self
            .tried
            .as_ref()
            .and_then(|tried| {
                candidates
                    .iter()
                    .position(|candidate| local.dialed(candidate.clone()) == *tried)
            })
            .map_or(0, |index| index + 1);
        let pair = ahead.get(next).or_else(|| ahead.first())?.clone();
        Some(local.dialed(pair))
    }

    /// Return the pairs the peer may complete a handshake under at `now`, most preferred first:
    /// a suite the peer authenticates under with the own suite it must dial, or `None` for any
    /// key the local node holds.
    ///
    /// A peer without a connection may use any suite it is accepted under, with any own key. A
    /// peer with a connection may use exactly the candidates preferred over the pair that
    /// connection runs under, to replace it. If no tracked set names the local node under a
    /// suite of the peer that is ahead of the peer suite of the connection, that suite is
    /// admitted with any own key ([Sessions::open]). For a peer with a connection, nothing is admitted
    /// while [Self::cooling] is true: [Self::reserve] would turn the replacement down after the
    /// handshake, when its dialer may already have moved traffic to it.
    pub fn admitted(
        &self,
        now: SystemTime,
        accepted: &[S],
        registered: &[(u64, S)],
        latest: Option<&S>,
        local: &Local<'_, S>,
    ) -> Vec<(S, Option<S>)> {
        if !matches!(self.status(), Status::Inert) && self.cooling(now) {
            return Vec::new();
        }
        self.sessions
            .open(accepted, &local.candidates(registered, latest), local)
    }

    /// Return what the listener is told for the peer before it answers a handshake: the pairs
    /// admitted at `now` ([Self::admitted]) with the connection the peer has now.
    ///
    /// The decision is taken once and changes nothing here. The listener hands it back to
    /// [Self::reserve], which admits the connection of that handshake under it, whatever peer
    /// sets are registered and whatever claims arrive while the handshake runs.
    pub fn decide(
        &self,
        now: SystemTime,
        accepted: &[S],
        registered: &[(u64, S)],
        latest: Option<&S>,
        local: &Local<'_, S>,
    ) -> Decision<S> {
        Decision {
            live: self.sessions.live(),
            pairs: self.admitted(now, accepted, registered, latest, local),
        }
    }

    /// Notes the pairs the peer is dialed under once a peer set is registered and the sets it
    /// evicts are gone. If the registration changed them, the next dial starts again at the
    /// first. A registration that leaves them as they were keeps the place of the next dial.
    ///
    /// ```text
    ///   dialed pairs   (b, b) (a, a)     the dial of (b, b) failed, (a, a) is next
    ///   a set of a     (a, a) (b, b)     changed, (a, a) is next as the first pair
    ///   a set of b     (b, b) (a, a)     changed again, (b, b) is next
    /// ```
    ///
    /// The pairs are compared as they are dialed ([Self::target]). A candidate without an own
    /// suite is dialed with the own suite the node retains, so the eviction of the last set
    /// that registered that suite leaves the pair as it was:
    ///
    /// ```text
    ///   tracked sets register a for the node     candidate (a, b)       dialed (a, b)
    ///   no tracked set does, a is retained       candidate (any, b)     dialed (a, b)
    /// ```
    pub fn reorder(&mut self, registered: &[(u64, S)], latest: Option<&S>, local: &Local<'_, S>) {
        let order: Vec<_> = local
            .candidates(registered, latest)
            .into_iter()
            .map(|pair| local.dialed(pair))
            .collect();
        if order != self.order {
            self.order = order;
            self.tried = None;
        }
    }

    /// Returns `true` if a reservation must wait at `now` for the cooldown of the peer's last
    /// reservation.
    pub fn cooling(&self, now: SystemTime) -> bool {
        now < self.next_reservable_at
    }

    /// Attempt to reserve a connection with the peer under `pair` for reservation `id`: for a
    /// handshake the listener answered under `decision`, or for a dial if `decision` is `None`.
    ///
    /// Checks that the peer is accepted under the peer suite of `pair`, and that the peer is
    /// not waiting for its cooldown ([Self::cooling]). A dial runs under the pair
    /// [Self::target] returned, which may replace the connection of the peer (if it has one), so
    /// it is not ranked here. A handshake the listener answered must be under a pair its
    /// decision admitted ([Self::decide]), and it may replace the connection of the peer only if
    /// the peer still has the connection the decision was taken for. On success, computes a
    /// jittered `next_dial_at` and sets `next_reservable_at` to `now + interval`.
    pub fn reserve(
        &mut self,
        context: &mut (impl Rng + Clock),
        interval: Duration,
        id: u64,
        pair: Pair<S>,
        decision: Option<&Decision<S>>,
        accepted: &[S],
    ) -> ReserveResult {
        // A connection the listener admitted before its handshake keeps that decision.
        let reservable = accepted.contains(&pair.peer)
            && match decision {
                Some(decision) => self.sessions.admitted(decision.live) && decision.admits(&pair),
                None => self.sessions.free(),
            };
        if !reservable {
            return ReserveResult::Unavailable;
        }
        let now = context.current();
        if self.cooling(now) {
            return ReserveResult::RateLimited;
        }
        if decision.is_none() {
            self.tried = Some(pair.clone());
        }
        self.sessions.reserve(id, pair);
        self.next_reservable_at = now.saturating_add_ext(interval);
        self.next_dial_at = self.next_reservable_at.add_jittered(context, interval / 2);
        ReserveResult::Reserved
    }

    /// Marks the reserved connection as connected under the own suite `own` its handshake used.
    ///
    /// The peer must have the status [Status::Reserved], or the status [Status::Active] with a
    /// reserved replacement.
    ///
    /// Returns [ConnectResult::Rejected] if the reserved connection is stale or its peer suite
    /// is not in `accepted`. A replacement is not ranked again: it was judged when it was
    /// reserved, and the listener switches to it without hearing from the dialer again
    /// ([Sessions::connect]). A connection that is admitted returns the next dial to the first
    /// candidate ([Self::target]).
    pub fn connect(&mut self, accepted: &[S], own: S) -> ConnectResult {
        let result = self.sessions.connect(accepted, own);
        if result != ConnectResult::Rejected {
            self.tried = None;
        }
        result
    }

    /// Releases reservation `id`.
    ///
    /// A dial that never connected leaves the next dial at the pair after its own
    /// ([Self::target]), whatever made it fail. A dial that failed while the peer was dialing
    /// too is no exception:
    ///
    /// ```text
    ///   dial (a1, b1)  ------x      x------  dial of the peer, known only from its claim
    ///   next dial      (a0, b0)
    /// ```
    ///
    /// The claim of a dialer carries a name and proves nothing. If a claim held the next dial in
    /// place, anyone who sends the name of the peer could stop the node from falling back to a
    /// pair that a peer that is behind accepts.
    ///
    /// A dial that was running when a registration changed the dialed pairs does not move the
    /// next dial when it fails: the registration returned it to the first pair.
    ///
    /// Returns `true` if this released the peer's connection, and `false` if it released a
    /// replacement. A replacement left behind becomes the peer's connection.
    pub fn release(&mut self, id: u64) -> bool {
        self.sessions.release(id)
    }

    /// Records that the dial that holds reservation `id` ends at `now`, just before that
    /// reservation is released. A dial that never connected moves the wait of a peer with
    /// several pairs ([Self::held]). A dial that connected changes nothing.
    ///
    /// # Panics
    ///
    /// Panics if the peer does not hold reservation `id`.
    pub fn ended(&mut self, id: u64, now: SystemTime) {
        assert!(
            self.sessions.slot(id).is_some(),
            "peer must hold the reservation of the dial that ended"
        );
        if !self.sessions.connected(id) {
            self.dial_ended_at = Some(now);
        }
    }

    /// Returns which connection reservation `id` holds, or `None` if the peer does not hold it.
    pub fn slot(&self, id: u64) -> Option<Slot> {
        self.sessions.slot(id)
    }

    /// Marks stale every connected connection whose peer suite fails `valid`
    /// ([Sessions::invalidate]).
    pub fn invalidate(&mut self, valid: impl Fn(&S) -> bool) {
        self.sessions.invalidate(valid);
    }

    /// Marks stale every connection, connected or not ([Sessions::expire]).
    pub fn expire(&mut self) {
        self.sessions.expire();
    }

    /// Returns which connections must be closed ([Sessions::teardown]).
    pub fn teardown(&self, eligible: bool) -> Teardown {
        self.sessions.teardown(eligible)
    }

    /// Returns the time until which a dial of the peer waits because the peer may be dialed
    /// under several pairs, if that time is after `now`.
    ///
    /// A listener drops a handshake over its quota without an answer, which a dialer cannot
    /// tell from a refusal, and every failed dial moves to the next pair. Dials that come
    /// faster than the listener admits them can alternate so that it only ever admits one of
    /// the pairs, the one it refuses:
    ///
    /// ```text
    ///   the listener admits one handshake a second, the dials come every 700ms
    ///   0 ms       (a1, b1)   admitted, refused: the listener has not learned a1 and b1
    ///   700 ms     (a0, b0)   dropped by the quota
    ///   1400 ms    (a1, b1)   admitted, refused
    ///   2100 ms    (a0, b0)   dropped by the quota
    /// ```
    ///
    /// So the next dial of such a peer comes no sooner than `interval` after its last failed
    /// dial ended ([Self::ended]). `interval` is the time in which a listener with the
    /// handshake quotas of the local node admits another handshake from one address. A
    /// listener that charged its quota for the failed dial did so before the dial ended,
    /// however long the dial took to reach it, and has refilled when the next one arrives:
    ///
    /// ```text
    ///   dial reserved      the listener charges      dial ends                    next dial
    ///   |------------------|-------------------------|--------- interval ---------|- jitter -|
    /// ```
    ///
    /// The jitter is the one drawn for the last reservation. A dial that ends by its own
    /// timeout tells nothing about its listener, which may charge its quota after that.
    ///
    /// A peer with one pair has no other pair to alternate with and never waits here.
    pub fn held(
        &self,
        now: SystemTime,
        interval: Duration,
        registered: &[(u64, S)],
        latest: Option<&S>,
        local: &Local<'_, S>,
    ) -> Option<SystemTime> {
        let jitter = self
            .next_dial_at
            .duration_since(self.next_reservable_at)
            .unwrap_or_default();
        let until = self
            .dial_ended_at?
            .saturating_add_ext(interval)
            .saturating_add_ext(jitter);

        // The pairs are counted only while that time has not passed.
        if until <= now {
            return None;
        }
        let candidates = local.candidates(registered, latest);
        (self.sessions.ahead(&candidates).len() > 1).then_some(until)
    }

    /// Returns [DialStatus::After] with the time the peer may be dialed again if that is after
    /// `now`, and [DialStatus::Now] otherwise.
    ///
    /// ```text
    ///   pairs that may be dialed     next dial
    ///   one                          last reservation + cooldown + jitter
    ///   several                      the later of last reservation + cooldown and
    ///                                last failed dial ended + interval, then + jitter
    /// ```
    ///
    /// The second row is the wait of [Self::held].
    pub fn dialable(
        &self,
        now: SystemTime,
        interval: Duration,
        registered: &[(u64, S)],
        latest: Option<&S>,
        local: &Local<'_, S>,
    ) -> DialStatus {
        let next = self
            .held(now, interval, registered, latest, local)
            .map_or(self.next_dial_at, |until| until.max(self.next_dial_at));
        if next > now {
            DialStatus::After(next)
        } else {
            DialStatus::Now
        }
    }
}

/// The mailboxes of the connections of each peer: its session and the connection reserved to
/// replace it.
///
/// A mailbox is kept in the slot the tracker connected its connection in, and moves with that
/// connection ([Sessions::release]).
pub struct Mailboxes<N, M> {
    /// Maps a peer's name to its mailbox.
    /// Set when a peer connects and cleared when it is killed or released.
    sessions: HashMap<N, M>,

    /// Maps a peer's name to the mailbox of a connection that replaces its current one.
    /// Moved to `sessions` when the current connection is released.
    replacements: HashMap<N, M>,
}

impl<N: Eq + Hash, M> Mailboxes<N, M> {
    /// Creates the mailboxes of no peer.
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            replacements: HashMap::new(),
        }
    }

    /// Keeps the mailbox of a connection the tracker connected as `result`.
    ///
    /// Returns `false` and keeps nothing if the tracker rejected the connection.
    pub fn connect(&mut self, name: N, result: ConnectResult, mailbox: M) -> bool {
        match result {
            ConnectResult::Rejected => return false,
            ConnectResult::Session => {
                self.sessions.insert(name, mailbox);
            }
            ConnectResult::Replacement => {
                // The tracker asks the old connection to close once this end's router has
                // installed the replacement (Routed). The replacement takes over when the
                // old connection is released.
                self.replacements.insert(name, mailbox);
            }
        }
        true
    }

    /// Removes and returns the mailbox of the session of `name` once this end's router has
    /// installed the connection held in `slot`, if that connection is a replacement whose
    /// mailbox is kept.
    pub fn routed(&mut self, name: &N, slot: Option<Slot>) -> Option<M> {
        if slot != Some(Slot::Replacement) || !self.replacements.contains_key(name) {
            return None;
        }
        self.sessions.remove(name)
    }

    /// Drops the mailbox of the connection the tracker released: the session if `session` is
    /// `true`, and the replacement otherwise.
    pub fn release(&mut self, name: N, session: bool) {
        if !session {
            // A replacement was released. The peer keeps its connection.
            self.replacements.remove(&name);
            return;
        }

        // The peer's connection was released. A connected replacement takes its place.
        self.sessions.remove(&name);
        if let Some(replacement) = self.replacements.remove(&name) {
            self.sessions.insert(name, replacement);
        }
    }

    /// Returns the mailbox of the connection of `name` held in `slot`, if kept.
    pub fn get(&self, name: &N, slot: Slot) -> Option<&M> {
        match slot {
            Slot::Session => self.sessions.get(name),
            Slot::Replacement => self.replacements.get(name),
        }
    }

    /// Removes and returns the mailbox of the connection of `name` held in `slot`, if kept.
    pub fn remove(&mut self, name: &N, slot: Slot) -> Option<M> {
        match slot {
            Slot::Session => self.sessions.remove(name),
            Slot::Replacement => self.replacements.remove(name),
        }
    }

    /// Removes and returns the mailboxes of the connections of `name` that `teardown` names,
    /// the session first.
    pub fn take(&mut self, name: &N, teardown: Teardown) -> impl Iterator<Item = M> {
        let session = teardown
            .session
            .then(|| self.remove(name, Slot::Session))
            .flatten();
        let replacement = teardown
            .replacement
            .then(|| self.remove(name, Slot::Replacement))
            .flatten();
        session.into_iter().chain(replacement)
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

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic};
    use rstest::rstest;

    /// Returns the pair of own suite `own` and peer suite `peer`.
    const fn pair(own: u8, peer: u8) -> Pair<u8> {
        Pair {
            own: Some(own),
            peer,
        }
    }

    /// Returns the candidates of two ends that both change suite in each set: the pair
    /// `(suite, suite)` for each of `suites`, most preferred first.
    fn both(suites: &[u8]) -> Vec<Pair<u8>> {
        suites.iter().map(|suite| pair(*suite, *suite)).collect()
    }

    /// Returns the connections of a peer with an active session under the pair (1, 1) as
    /// reservation 0.
    fn active() -> Sessions<u8> {
        let mut sessions = Sessions::new();
        sessions.reserve(0, pair(1, 1));
        assert_eq!(sessions.connect(&[1], 1), ConnectResult::Session);
        sessions
    }

    /// Returns the suites of a local node whose own suite pairs with every suite of a peer, so
    /// [Sessions::open] admits a peer with a session under candidates only.
    fn named() -> Local<'static, u8> {
        Local::new(&[(0, 1)], &[], |_, _| true)
    }

    /// Suites pair when they have the same tens digit, which stands for the protocol.
    fn same_protocol(own: &u8, peer: &u8) -> bool {
        own / 10 == peer / 10
    }

    /// Checks the candidates of a peer: the preferred pair of its newest suite with the newest
    /// own suite that pairs, then the pair of each tracked set that names both ends, newest
    /// first, without duplicates.
    #[test]
    fn test_candidates_are_the_preferred_pair_then_shared_sets() {
        // Set 10 names both ends, set 11 only the local node, set 12 only the peer.
        let own = [(10, 1), (11, 2)];
        let local = Local::new(&own, &[], same_protocol);
        let peer = [(10, 5), (12, 6)];
        assert_eq!(
            local.candidates(&peer, Some(&6)),
            vec![pair(2, 6), pair(1, 5)]
        );

        // A set that names both under the preferred pair adds nothing.
        let peer = [(10, 5), (11, 6)];
        assert_eq!(
            local.candidates(&peer, Some(&6)),
            vec![pair(2, 6), pair(1, 5)]
        );

        // An own suite of another protocol is not preferred for the peer's newest suite. The
        // pair of the set that names both still follows.
        let own = [(10, 1), (11, 12)];
        let local = Local::new(&own, &[], same_protocol);
        let peer = [(10, 5), (12, 6)];
        assert_eq!(
            local.candidates(&peer, Some(&6)),
            vec![pair(1, 6), pair(1, 5)]
        );
    }

    /// Checks that a node no tracked set names under a suite that pairs prefers no own suite:
    /// its candidate stands for a connection under any own key, and the last suite a peer set
    /// registered only chooses the key of a dial.
    #[test]
    fn test_unregistered_own_suite_ranks_with_any_other() {
        let local = Local::new(&[], &[3, 14], same_protocol);
        let candidates = local.candidates(&[(10, 5)], Some(&5));
        assert_eq!(candidates, vec![Pair { own: None, peer: 5 }]);
        assert_eq!(local.retained(&5), Some(3));
        assert_eq!(local.retained(&15), Some(14));
        assert_eq!(local.retained(&25), None);

        // A connection under that suite ranks first whatever own key it runs under, so nothing
        // is ahead of it.
        for own in [3, 4] {
            let mut sessions = Sessions::new();
            sessions.reserve(0, pair(own, 5));
            assert_eq!(sessions.connect(&[5], own), ConnectResult::Session);
            assert!(sessions.ahead(&candidates).is_empty());
            assert!(sessions.open(&[5], &candidates, &local).is_empty());
        }
    }

    /// Checks that a registration that leaves the pairs a peer is dialed under as they were
    /// keeps the place of the next dial, also when it changes how a candidate spells the own
    /// suite. Set 0 gives the node key 11 under protocol 1. Once it is evicted no tracked set
    /// names the node under that protocol, so the preferred pair has no own suite, and the dial
    /// still runs under the retained key 11. A registration that gives the node another key
    /// changes the pairs and returns the next dial to the first.
    ///
    /// ```text
    ///   tracked sets     dialed pairs          next dial
    ///   0, 1, 2          (11, 12) (21, 22)     (21, 22), the dial of (11, 12) failed
    ///   1, 2, 3          (11, 12) (21, 22)     (21, 22)
    ///   2, 3, 4          (13, 12)              (13, 12)
    /// ```
    #[test]
    fn test_dial_position_stays_while_the_dialed_pairs_stay() {
        deterministic::Runner::default().start(|mut context| async move {
            // Set 0 names the node under protocol 1, set 1 names both ends under protocol 2,
            // and set 2 names the peer under protocol 1.
            let peer = [(1, 22), (2, 12)];
            let own = [(0, 11), (1, 21)];
            let last = [11, 21];
            let local = Local::new(&own, &last, same_protocol);
            let mut dialing = Dialing::new();
            dialing.reorder(&peer, Some(&12), &local);

            // The dial of the preferred pair fails, so the pair of set 1 is next.
            assert_eq!(dialing.target(&peer, Some(&12), &local), Some(pair(11, 12)));
            assert_eq!(
                dialing.reserve(
                    &mut context,
                    Duration::ZERO,
                    0,
                    pair(11, 12),
                    None,
                    &[12, 22]
                ),
                ReserveResult::Reserved
            );
            assert!(dialing.release(0));
            assert_eq!(dialing.target(&peer, Some(&12), &local), Some(pair(21, 22)));

            // Set 3 names neither end and evicts set 0. The node still dials the newest suite
            // of the peer with key 11, so the pair of set 1 stays next.
            let own = [(1, 21)];
            let local = Local::new(&own, &last, same_protocol);
            assert_eq!(
                local.candidates(&peer, Some(&12)),
                [
                    Pair {
                        own: None,
                        peer: 12
                    },
                    pair(21, 22)
                ]
            );
            dialing.reorder(&peer, Some(&12), &local);
            assert_eq!(dialing.target(&peer, Some(&12), &local), Some(pair(21, 22)));

            // Set 4 gives the node key 13 under protocol 1 and evicts set 1. The dialed pairs
            // change, so the next dial starts again at the first.
            let (peer, own, last) = ([(2, 12)], [(4, 13)], [21, 13]);
            let local = Local::new(&own, &last, same_protocol);
            dialing.reorder(&peer, Some(&12), &local);
            assert_eq!(dialing.target(&peer, Some(&12), &local), Some(pair(13, 12)));
        });
    }

    /// Returns the state of a peer that sets register under each of `suites`, oldest first,
    /// like the local node, with a connection under the pair of the first of them as
    /// reservation 0. Returns it with what the sets register for each end and the suites the
    /// peer is accepted under.
    fn linked(
        context: &mut deterministic::Context,
        suites: &[u8],
    ) -> (Dialing<u8>, Vec<(u64, u8)>, Vec<u8>) {
        let registered: Vec<_> = (0..).zip(suites.iter().copied()).collect();
        let accepted: Vec<_> = suites.iter().rev().copied().collect();
        let oldest = suites[0];
        let mut dialing = Dialing::new();
        assert_eq!(
            dialing.reserve(
                context,
                Duration::ZERO,
                0,
                pair(oldest, oldest),
                None,
                &accepted
            ),
            ReserveResult::Reserved
        );
        assert_eq!(dialing.connect(&accepted, oldest), ConnectResult::Session);
        (dialing, registered, accepted)
    }

    /// Checks that the dial after a failed dial runs under the next pair, also when the
    /// connection of the peer closed while the failed dial ran. That dial was reserved to
    /// replace the connection and became the connection of the peer when the old one closed.
    ///
    /// ```text
    ///   order (2, 2) (1, 1), connection under (1, 1)     may dial (2, 2)
    ///   the dial of (2, 2) fails                         (2, 2) is next, the only pair ahead
    ///   the dial of (2, 2) runs, (1, 1) closes           may dial (2, 2) (1, 1)
    ///   the dial of (2, 2) fails                         (1, 1) is next
    /// ```
    #[test]
    fn test_failed_dial_is_followed_by_the_next_pair_once_the_connection_is_gone() {
        deterministic::Runner::default().start(|mut context| async move {
            let (mut dialing, registered, accepted) = linked(&mut context, &[1, 2]);
            let local = Local::new(&registered, &[], |_, _| true);
            let target = |dialing: &Dialing<u8>| dialing.target(&registered, Some(&2), &local);
            let mut dial = |dialing: &mut Dialing<u8>, id: u64| {
                assert_eq!(target(dialing), Some(pair(2, 2)));
                assert_eq!(
                    dialing.reserve(
                        &mut context,
                        Duration::ZERO,
                        id,
                        pair(2, 2),
                        None,
                        &accepted
                    ),
                    ReserveResult::Reserved
                );
            };

            // A replacement dial fails. The only pair ahead of the connection is dialed again.
            dial(&mut dialing, 1);
            assert!(!dialing.release(1));
            dial(&mut dialing, 2);

            // The connection closes while that dial runs, and the dial fails.
            assert!(dialing.release(0));
            assert_eq!(dialing.status(), Status::Reserved);
            assert!(dialing.release(2));

            // The pair after the one tried last is next.
            assert_eq!(target(&dialing), Some(pair(1, 1)));
        });
    }

    /// Checks that the first dial after a connection closed runs under the pair after the one
    /// tried last, whatever the number of replacement dials that failed before.
    ///
    /// ```text
    ///   order (3, 3) (2, 2) (1, 1), connection under (1, 1)
    ///   failed replacement dials     the last one     first dial once (1, 1) closed
    ///   1                            (3, 3)           (2, 2)
    ///   2                            (2, 2)           (1, 1)
    ///   3                            (3, 3)           (2, 2)
    ///   4                            (2, 2)           (1, 1)
    /// ```
    #[rstest]
    #[case(1, 2)]
    #[case(2, 1)]
    #[case(3, 2)]
    #[case(4, 1)]
    fn test_dial_after_a_connection_closed_follows_the_pair_tried_last(
        #[case] failed: u64,
        #[case] next: u8,
    ) {
        deterministic::Runner::default().start(|mut context| async move {
            let (mut dialing, registered, accepted) = linked(&mut context, &[1, 2, 3]);
            let local = Local::new(&registered, &[], |_, _| true);

            // Replacement dials fail under the two pairs ahead of the connection in turn.
            for id in 1..=failed {
                let tried = if id % 2 == 1 { 3 } else { 2 };
                assert_eq!(
                    dialing.target(&registered, Some(&3), &local),
                    Some(pair(tried, tried))
                );
                assert_eq!(
                    dialing.reserve(
                        &mut context,
                        Duration::ZERO,
                        id,
                        pair(tried, tried),
                        None,
                        &accepted
                    ),
                    ReserveResult::Reserved
                );
                assert!(!dialing.release(id));
            }

            // The connection closes.
            assert!(dialing.release(0));
            assert_eq!(
                dialing.target(&registered, Some(&3), &local),
                Some(pair(next, next))
            );
        });
    }

    /// Checks when a peer may be dialed again after a dial that failed. A peer that may be
    /// dialed under several pairs waits for the interval from the end of that dial, and a peer
    /// that may be dialed under one pair waits for its cooldown alone. A reservation waits for
    /// the cooldown alone in every case.
    ///
    /// ```text
    ///   cooldown 1200ms with a jitter of up to 1200ms, interval 3500ms
    ///   the dial fails 400ms after it was reserved
    ///
    ///   suites of both ends     connection     pairs to dial     next dial after that reservation
    ///   1                       none           (1, 1)            1200ms to 2400ms
    ///   1 2                     none           (2, 2) (1, 1)     3900ms to 5100ms
    ///   1 2                     (1, 1)         (2, 2)            1200ms to 2400ms
    ///   1 2 3                   (1, 1)         (3, 3) (2, 2)     3900ms to 5100ms
    /// ```
    #[rstest]
    #[case::one_pair(&[1], false, false)]
    #[case::two_pairs(&[1, 2], false, true)]
    #[case::one_pair_ahead(&[1, 2], true, false)]
    #[case::two_pairs_ahead(&[1, 2, 3], true, true)]
    fn test_peer_with_several_pairs_waits_longer_for_its_next_dial(
        #[case] suites: &'static [u8],
        #[case] connected: bool,
        #[case] waits: bool,
        #[values(0, 1, 2)] seed: u64,
    ) {
        const COOLDOWN: Duration = Duration::from_millis(1200);
        const INTERVAL: Duration = Duration::from_millis(3500);
        const TOOK: Duration = Duration::from_millis(400);
        deterministic::Runner::seeded(seed).start(|mut context| async move {
            let registered: Vec<_> = (0..).zip(suites.iter().copied()).collect();
            let latest = suites.last();
            let local = Local::new(&registered, &[], |_, _| true);
            let mut dialing = Dialing::new();
            let reserve = |context: &mut deterministic::Context,
                           dialing: &mut Dialing<u8>,
                           id: u64,
                           suite: u8| {
                let reserved =
                    dialing.reserve(context, COOLDOWN, id, pair(suite, suite), None, suites);
                assert_eq!(reserved, ReserveResult::Reserved);
                context.current()
            };

            // The peer has a connection under the oldest pair, or none.
            if connected {
                reserve(&mut context, &mut dialing, 0, suites[0]);
                assert_eq!(dialing.connect(suites, suites[0]), ConnectResult::Session);
                context.sleep(COOLDOWN).await;
            }

            // A dial of the newest pair is reserved and fails after some time.
            let start = reserve(&mut context, &mut dialing, 1, *latest.unwrap());
            context.sleep(TOOK).await;
            dialing.ended(1, context.current());
            assert_eq!(dialing.release(1), !connected);

            // With no interval, the next dial comes one cooldown and its jitter after the
            // reservation.
            let status =
                |now, interval| dialing.dialable(now, interval, &registered, latest, &local);
            let after = |interval| match status(start, interval) {
                DialStatus::After(at) => at.duration_since(start).unwrap(),
                status => panic!("peer must wait: {status:?}"),
            };
            let base = after(Duration::ZERO);
            assert!((COOLDOWN..=COOLDOWN * 2).contains(&base), "{base:?}");

            // Only a peer with several pairs to dial waits for the interval from the end of
            // the dial, with the same jitter.
            let wait = if waits {
                TOOK + INTERVAL + (base - COOLDOWN)
            } else {
                base
            };
            assert_eq!(after(INTERVAL), wait);
            assert_eq!(status(start + wait, INTERVAL), DialStatus::Now);

            // A reservation waits for the cooldown.
            assert!(dialing.cooling(start + COOLDOWN - Duration::from_millis(1)));
            assert!(!dialing.cooling(start + COOLDOWN));
        });
    }

    /// Checks that a dial that connected does not make a peer with several pairs wait. Its
    /// connection closes later, and the peer may be dialed as if no interval were given.
    #[test]
    fn test_dial_that_connected_sets_no_wait() {
        const COOLDOWN: Duration = Duration::from_millis(1200);
        const INTERVAL: Duration = Duration::from_millis(3500);
        deterministic::Runner::default().start(|mut context| async move {
            let (registered, suites) = ([(0, 1), (1, 2)], [2, 1]);
            let local = Local::new(&registered, &[], |_, _| true);
            let mut dialing = Dialing::new();

            // The dial of the newer pair connects, and the connection closes.
            assert_eq!(
                dialing.reserve(&mut context, COOLDOWN, 0, pair(2, 2), None, &suites),
                ReserveResult::Reserved
            );
            assert_eq!(dialing.connect(&suites, 2), ConnectResult::Session);
            context.sleep(Duration::from_millis(400)).await;
            let now = context.current();
            dialing.ended(0, now);
            assert!(dialing.release(0));

            // Two pairs may be dialed, and the interval changes nothing.
            assert_eq!(
                local.candidates(&registered, Some(&2)),
                vec![pair(2, 2), pair(1, 1)]
            );
            let status = |interval| dialing.dialable(now, interval, &registered, Some(&2), &local);
            assert!(matches!(status(INTERVAL), DialStatus::After(_)));
            assert_eq!(status(INTERVAL), status(Duration::ZERO));
            assert_eq!(
                dialing.held(now, INTERVAL, &registered, Some(&2), &local),
                None
            );
        });
    }

    /// Checks that a peer that was never dialed may be dialed at once, also under several pairs
    /// and at the first instant of the clock.
    #[test]
    fn test_peer_never_dialed_does_not_wait() {
        let registered = [(0, 1), (1, 2)];
        let local = Local::new(&registered, &[], |_, _| true);
        let dialing = Dialing::<u8>::new();
        assert_eq!(
            local.candidates(&registered, Some(&2)),
            vec![pair(2, 2), pair(1, 1)]
        );
        let status = dialing.dialable(
            SystemTime::UNIX_EPOCH,
            Duration::from_secs(1),
            &registered,
            Some(&2),
            &local,
        );
        assert_eq!(status, DialStatus::Now);
    }

    /// Checks that a dial that was running when a registration changed the dialed pairs does
    /// not move the next dial when it fails. The registration returned the next dial to the
    /// first pair, whether the pair of the running dial is still dialed or left the order.
    ///
    /// ```text
    ///   order (3, 3) (2, 2) (1, 1), the dial of (2, 2) runs
    ///   a set of suite 4 is registered     order                          the dial fails
    ///   set 0 stays                        (4, 4) (3, 3) (2, 2) (1, 1)    (4, 4) is next
    ///   sets 0 and 1 are evicted           (4, 4) (3, 3)                  (4, 4) is next
    /// ```
    #[rstest]
    #[case::pair_stays(0)]
    #[case::pair_left(2)]
    fn test_dial_running_across_a_registration_that_changes_the_order(#[case] evicted: usize) {
        deterministic::Runner::default().start(|mut context| async move {
            // Sets 0 to 2 register both ends under suites 1 to 3. The dial of (3, 3) fails and
            // the dial of (2, 2) runs.
            let sets = [(0, 1), (1, 2), (2, 3), (3, 4)];
            let local = Local::new(&sets[..3], &[], |_, _| true);
            let mut dialing = Dialing::new();
            dialing.reorder(&sets[..3], Some(&3), &local);
            for (id, suite) in [(0, 3), (1, 2)] {
                assert_eq!(
                    dialing.target(&sets[..3], Some(&3), &local),
                    Some(pair(suite, suite))
                );
                assert_eq!(
                    dialing.reserve(
                        &mut context,
                        Duration::ZERO,
                        id,
                        pair(suite, suite),
                        None,
                        &[3, 2, 1]
                    ),
                    ReserveResult::Reserved
                );
                if id == 0 {
                    assert!(dialing.release(id));
                }
            }

            // Set 3 registers both ends under suite 4 and evicts the first `evicted` sets.
            let tracked = &sets[evicted..];
            let local = Local::new(tracked, &[], |_, _| true);
            dialing.reorder(tracked, Some(&4), &local);

            // The running dial fails. The first pair is next, and the one after it follows.
            assert!(dialing.release(1));
            assert_eq!(dialing.target(tracked, Some(&4), &local), Some(pair(4, 4)));
            assert_eq!(
                dialing.reserve(
                    &mut context,
                    Duration::ZERO,
                    2,
                    pair(4, 4),
                    None,
                    &[4, 3, 2, 1]
                ),
                ReserveResult::Reserved
            );
            assert!(dialing.release(2));
            assert_eq!(dialing.target(tracked, Some(&4), &local), Some(pair(3, 3)));
        });
    }

    /// Checks the dials of a peer before any peer set is registered, as those of a
    /// bootstrapper: the one pair of its suite with the choice of the handshake is dialed again
    /// after each failed dial. Once sets give the local node own suites, each failed dial moves
    /// to the next of them.
    #[test]
    fn test_dials_before_any_registration_retry_the_one_pair() {
        deterministic::Runner::default().start(|mut context| async move {
            // No set is registered: the peer is dialed under its suite 5 with any own key.
            let any = Pair { own: None, peer: 5 };
            let local = Local::new(&[], &[], |_, _| true);
            let mut dialing = Dialing::new();
            for id in 0..3 {
                assert_eq!(dialing.target(&[], Some(&5), &local), Some(any.clone()));
                assert_eq!(
                    dialing.reserve(&mut context, Duration::ZERO, id, any.clone(), None, &[5]),
                    ReserveResult::Reserved
                );
                assert!(dialing.release(id));
            }

            // Sets 0 and 1 give the local node suites 1 and 2 and do not name the peer.
            let own = [(0, 1), (1, 2)];
            let local = Local::new(&own, &[1, 2], |_, _| true);
            dialing.reorder(&[], Some(&5), &local);
            for (id, suite) in [(3, 2), (4, 1), (5, 2)] {
                assert_eq!(dialing.target(&[], Some(&5), &local), Some(pair(suite, 5)));
                assert_eq!(
                    dialing.reserve(&mut context, Duration::ZERO, id, pair(suite, 5), None, &[5]),
                    ReserveResult::Reserved
                );
                assert!(dialing.release(id));
            }
        });
    }

    /// Checks that a session under the most preferred pair cannot be replaced, that a more
    /// preferred pair may replace it, and that the replacement takes over once the session is
    /// released.
    #[test]
    fn test_replacement_takes_over_when_session_is_released() {
        // Nothing may be reserved while the session runs under the most preferred pair.
        let mut sessions = active();
        let candidates = both(&[1]);
        assert!(sessions.ahead(&candidates).is_empty());
        assert!(sessions.open(&[1], &candidates, &named()).is_empty());

        // A more preferred pair may replace the session. No other pair may.
        let suites = [2, 1];
        let candidates = both(&suites);
        assert_eq!(sessions.ahead(&candidates), [pair(2, 2)]);
        assert_eq!(
            sessions.open(&suites, &candidates, &named()),
            [(2, Some(2))]
        );
        assert!(sessions.free());

        // One replacement is reserved at a time.
        assert_eq!(sessions.slot(1), None);
        sessions.reserve(1, pair(2, 2));
        assert_eq!(sessions.slot(0), Some(Slot::Session));
        assert_eq!(sessions.slot(1), Some(Slot::Replacement));
        assert!(sessions.ahead(&candidates).is_empty());
        assert!(sessions.open(&suites, &candidates, &named()).is_empty());
        assert!(!sessions.free());

        // The replacement connects next to the session and takes over when the session is
        // released.
        assert!(sessions.connected(0));
        assert!(!sessions.connected(1));
        assert_eq!(sessions.connect(&suites, 2), ConnectResult::Replacement);
        assert!(sessions.connected(1));
        assert!(sessions.release(0));
        assert_eq!(sessions.slot(0), None);
        assert_eq!(sessions.slot(1), Some(Slot::Session));
        assert!(sessions.connected(1));
        assert_eq!(sessions.status(), Status::Active);
        assert!(sessions.ahead(&candidates).is_empty());
        assert!(sessions.release(1));
        assert_eq!(sessions.status(), Status::Inert);
    }

    /// Checks that a pair that differs from that of the session in the own suite alone, or in
    /// the peer suite alone, replaces it when it is a candidate ahead of it.
    #[rstest]
    #[case::own(pair(2, 1))]
    #[case::peer(pair(1, 2))]
    #[case::both(pair(2, 2))]
    fn test_either_suite_of_a_pair_replaces_the_session(#[case] newer: Pair<u8>) {
        let mut sessions = active();
        let suites = [newer.peer, 1];
        let candidates = [newer.clone(), pair(1, 1)];
        assert_eq!(
            sessions.open(&suites, &candidates, &named()),
            [(newer.peer, newer.own)]
        );
        assert_eq!(sessions.ahead(&candidates), std::slice::from_ref(&newer));
        sessions.reserve(1, newer.clone());
        assert_eq!(
            sessions.connect(&suites, newer.own.unwrap()),
            ConnectResult::Replacement
        );
    }

    /// Checks that a peer with a session is admitted exactly under the candidates ahead of its
    /// pair: not under a pair that is no candidate, not under the peer suite of a candidate
    /// with another own suite, and not under a candidate behind the session.
    #[test]
    fn test_only_candidates_ahead_of_the_session_are_open() {
        // The session runs under the middle of three candidates.
        let mut sessions = Sessions::new();
        let suites = [3, 2, 1];
        let candidates = [pair(3, 3), pair(2, 2), pair(1, 1)];
        sessions.reserve(0, pair(2, 2));
        assert_eq!(sessions.connect(&suites, 2), ConnectResult::Session);
        assert_eq!(
            sessions.open(&suites, &candidates, &named()),
            [(3, Some(3))]
        );
        assert_eq!(sessions.ahead(&candidates), [pair(3, 3)]);

        // A session under a pair that is no candidate ranks last. Every candidate is ahead.
        let mut sessions = Sessions::new();
        sessions.reserve(0, pair(9, 1));
        assert_eq!(sessions.connect(&suites, 9), ConnectResult::Session);
        assert_eq!(
            sessions.open(&suites, &candidates, &named()),
            [(3, Some(3)), (2, Some(2)), (1, Some(1))]
        );
        assert_eq!(sessions.ahead(&candidates), candidates);

        // A peer without a session is admitted under any accepted suite and any own key.
        let sessions = Sessions::<u8>::new();
        assert_eq!(
            sessions.open(&suites, &candidates, &named()),
            [(3, None), (2, None), (1, None)]
        );
        assert_eq!(sessions.ahead(&candidates), candidates);
        assert!(sessions.free());
    }

    /// Checks what a local node that no tracked set names admits while it has a session: each
    /// suite of the peer ahead of the peer suite of the session, under any own key, and
    /// nothing at or behind it.
    ///
    /// ```text
    ///   suites of the peer   3   2   1        newest first
    ///   session (9, 1)       admits 3 and 2
    ///   session (9, 2)       admits 3
    ///   session (9, 3)       admits nothing
    /// ```
    #[rstest]
    #[case::oldest(1, &[(3, None), (2, None)])]
    #[case::middle(2, &[(3, None)])]
    #[case::newest(3, &[])]
    fn test_node_no_set_names_admits_peer_suites_ahead_under_any_key(
        #[case] live: u8,
        #[case] admitted: &[(u8, Option<u8>)],
    ) {
        // The only candidate is the newest suite of the peer under any own key.
        let local = Local::new(&[], &[], |_, _| true);
        let suites = [3, 2, 1];
        let candidates = local.candidates(&[(0, 1), (1, 2), (2, 3)], Some(&3));
        assert_eq!(candidates, [Pair { own: None, peer: 3 }]);

        // The session runs under own key 9, which no set registers.
        let mut sessions = Sessions::new();
        sessions.reserve(0, pair(9, live));
        assert_eq!(sessions.connect(&suites, 9), ConnectResult::Session);
        assert_eq!(sessions.open(&suites, &candidates, &local), admitted);
    }

    /// Checks that a node prefers no own key only for the suites no own suite pairs with. Sets
    /// name the local node under protocol 1 alone. A suite of the peer under protocol 2 is
    /// admitted under any own key, and its suite under protocol 1 only under the own suite of
    /// the set that names both.
    #[test]
    fn test_node_named_under_one_protocol_admits_any_key_under_the_other() {
        // Set 1 names both nodes under protocol 1. Sets 0 and 2 name the peer under protocol 2.
        let own = [(1, 11)];
        let local = Local::new(&own, &[], same_protocol);
        let suites = [25, 12, 21];
        let candidates = local.candidates(&[(0, 21), (1, 12), (2, 25)], Some(&25));
        assert_eq!(
            candidates,
            [
                Pair {
                    own: None,
                    peer: 25
                },
                pair(11, 12)
            ]
        );

        // The session runs under the oldest suite of the peer.
        let mut sessions = Sessions::new();
        sessions.reserve(0, pair(29, 21));
        assert_eq!(sessions.connect(&suites, 29), ConnectResult::Session);
        assert_eq!(
            sessions.open(&suites, &candidates, &local),
            [(25, None), (12, Some(11))]
        );
    }

    /// Checks that a connection takes the own suite its handshake used when it connects, so a
    /// dial that left the choice to the handshake is ranked by the suite it ran under.
    #[test]
    fn test_connect_records_the_own_suite_used() {
        let mut sessions = Sessions::new();
        let candidates = both(&[2, 1]);
        sessions.reserve(0, Pair { own: None, peer: 1 });
        assert_eq!(sessions.connect(&[2, 1], 1), ConnectResult::Session);
        assert_eq!(sessions.ahead(&candidates), [pair(2, 2)]);
        assert_eq!(sessions.ahead(&both(&[1])), []);
    }

    /// Checks that releasing a replacement, reserved or connected, leaves the session active and
    /// replaceable again.
    #[rstest]
    #[case::reserved(false)]
    #[case::connected(true)]
    fn test_released_replacement_leaves_session(#[case] connected: bool) {
        let mut sessions = active();
        let candidates = both(&[2, 1]);
        sessions.reserve(1, pair(2, 2));
        if connected {
            assert_eq!(sessions.connect(&[2, 1], 2), ConnectResult::Replacement);
        }
        assert!(!sessions.release(1));
        assert_eq!(sessions.status(), Status::Active);
        assert_eq!(sessions.ahead(&candidates), [pair(2, 2)]);
    }

    /// Checks that a replacement still reserved when the session is released becomes a reserved
    /// session and connects as one.
    #[test]
    fn test_reserved_replacement_becomes_reserved_session() {
        let mut sessions = active();
        sessions.reserve(1, pair(2, 2));
        assert!(sessions.release(0));
        assert_eq!(sessions.status(), Status::Reserved);
        assert!(!sessions.connected(1));
        assert_eq!(sessions.connect(&[2, 1], 2), ConnectResult::Session);
        assert_eq!(sessions.status(), Status::Active);
        assert!(sessions.connected(1));
    }

    /// Checks that a reserved session connects only if the suites it connects with list its
    /// peer suite, whatever suites were accepted while it was reserved, and never once expired.
    #[rstest]
    #[case::listed(&[2, 1], false, ConnectResult::Session)]
    #[case::unlisted(&[2], false, ConnectResult::Rejected)]
    #[case::expired(&[1], true, ConnectResult::Rejected)]
    fn test_reserved_session_is_checked_at_connect(
        #[case] suites: &[u8],
        #[case] expired: bool,
        #[case] expected: ConnectResult,
    ) {
        let mut sessions = Sessions::new();
        sessions.reserve(0, pair(1, 1));
        sessions.invalidate(|_| false);
        if expired {
            sessions.expire();
        }
        assert_eq!(sessions.connect(suites, 1), expected);
    }

    /// Checks that a reserved replacement connects if the suites it connects with list its peer
    /// suite, whatever their order and whatever the state of the session, and never once
    /// expired.
    #[rstest]
    #[case::preferred(&[2, 1], false, false, ConnectResult::Replacement)]
    #[case::unlisted(&[1], false, false, ConnectResult::Rejected)]
    #[case::rolled_back(&[1, 2], false, false, ConnectResult::Replacement)]
    #[case::session_unlisted(&[2], false, false, ConnectResult::Replacement)]
    #[case::session_stale(&[1, 2], true, false, ConnectResult::Replacement)]
    #[case::expired(&[2, 1], false, true, ConnectResult::Rejected)]
    fn test_reserved_replacement_is_checked_at_connect(
        #[case] suites: &[u8],
        #[case] session_stale: bool,
        #[case] expired: bool,
        #[case] expected: ConnectResult,
    ) {
        let mut sessions = active();
        sessions.reserve(1, pair(2, 2));
        if session_stale {
            sessions.invalidate(|suite| *suite != 1);
        }
        if expired {
            sessions.expire();
        }
        assert_eq!(sessions.connect(suites, 2), expected);
        assert_eq!(
            sessions.status(),
            Status::Active,
            "connecting a replacement leaves the session"
        );
    }

    /// Checks that a replacement the dialer reserved connects although a set registered while
    /// its handshake ran ranks the session ahead of it, and that a later replacement then moves
    /// the connection back:
    ///
    /// ```text
    ///   candidates          session   replacement
    ///   (2, 1), (1, 1)      (1, 1)    (2, 1) reserved, it is ahead
    ///   (1, 1), (2, 1)      (1, 1)    (2, 1) connects all the same
    ///   (1, 1), (2, 1)      (2, 1)    -      (1, 1) is ahead again
    /// ```
    #[test]
    fn test_replacement_connects_although_its_pair_is_no_longer_ahead() {
        let mut sessions = active();
        let candidates = [pair(2, 1), pair(1, 1)];
        assert_eq!(sessions.ahead(&candidates), [pair(2, 1)]);
        sessions.reserve(1, pair(2, 1));

        // A set registers the pair of the session again. The replacement connects and takes
        // over once the session is released.
        let rolled_back = [pair(1, 1), pair(2, 1)];
        assert_eq!(sessions.connect(&[1], 2), ConnectResult::Replacement);
        assert!(sessions.release(0));
        assert_eq!(sessions.slot(1), Some(Slot::Session));

        // The pair of the old session is ahead of the new one, so a later replacement may move
        // the connection back.
        assert_eq!(sessions.ahead(&rolled_back), [pair(1, 1)]);
    }

    /// Checks that teardown names each connection that is stale, and every connection of a peer
    /// that is not eligible. Only the peer suite of a connection makes it stale.
    #[test]
    fn test_teardown_names_each_invalid_connection() {
        assert_eq!(
            Sessions::<u8>::new().teardown(false),
            Teardown {
                session: false,
                replacement: false
            }
        );

        let mut sessions = active();
        assert_eq!(
            sessions.teardown(true),
            Teardown {
                session: false,
                replacement: false
            }
        );
        assert_eq!(
            sessions.teardown(false),
            Teardown {
                session: true,
                replacement: false
            }
        );

        sessions.reserve(1, pair(7, 2));
        assert_eq!(
            sessions.teardown(false),
            Teardown {
                session: true,
                replacement: true
            }
        );

        // The replacement runs under own suite 7 and peer suite 2. Peer suite 2 loses its last
        // registration while own suite 7 is still valid: only the replacement is stale.
        assert_eq!(sessions.connect(&[2, 1], 7), ConnectResult::Replacement);
        sessions.invalidate(|suite| *suite != 2);
        assert_eq!(
            sessions.teardown(true),
            Teardown {
                session: false,
                replacement: true
            }
        );

        sessions.invalidate(|_| false);
        assert_eq!(
            sessions.teardown(true),
            Teardown {
                session: true,
                replacement: true
            }
        );
    }

    /// Checks that a connection stays valid when no suite equal to its own suite is valid any
    /// more, as when the set that registered the own suite is evicted.
    #[test]
    fn test_own_suite_never_makes_a_connection_stale() {
        let mut sessions = Sessions::new();
        sessions.reserve(0, pair(7, 1));
        assert_eq!(sessions.connect(&[1], 7), ConnectResult::Session);
        sessions.invalidate(|suite| *suite == 1);
        assert!(!sessions.teardown(true).any());
    }

    /// Checks that a second reservation panics while the first has not connected, so a peer never
    /// holds two reservations that could connect.
    #[test]
    #[should_panic(expected = "session must be connected before its replacement is reserved")]
    fn test_reserve_before_session_connects_panics() {
        let mut sessions = Sessions::new();
        sessions.reserve(0, pair(1, 1));
        sessions.reserve(1, pair(2, 2));
    }

    /// Checks that releasing a reservation the peer does not hold panics.
    #[test]
    #[should_panic(expected = "peer must hold the reservation being released")]
    fn test_release_of_unknown_reservation_panics() {
        active().release(1);
    }
}
